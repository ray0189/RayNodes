package ops

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
	"github.com/raynodes/raynodes/redact"
)

func init() {
	rpcs["docker.meta"] = dockerMeta
	rpcs["sys.listeners"] = sysListeners
	streams["logs.collect"] = logsCollect
}

// ---------------------------------------------------------------- docker.meta

// ContainerMeta is what the metrics collector cannot read from cgroups.
type ContainerMeta struct {
	Name      string `json:"name"`
	Image     string `json:"image,omitempty"`
	Project   string `json:"project,omitempty"`
	State     string `json:"state"`
	Health    string `json:"health,omitempty"`
	Restarts  int    `json:"restarts"`
	OOMKilled bool   `json:"oom_killed,omitempty"`
}

const maxMetaContainers = 128

func dockerMeta(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	cs, err := e.containers(ctx)
	if err != nil {
		return nil, err
	}
	if len(cs) > maxMetaContainers {
		cs = cs[:maxMetaContainers]
	}
	out := make(map[string]ContainerMeta, len(cs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, c := range cs {
		m := ContainerMeta{Image: c.Image, State: c.State, Project: c.Labels["com.docker.compose.project"]}
		if len(c.Names) > 0 {
			m.Name = strings.TrimPrefix(c.Names[0], "/")
		}
		wg.Add(1)
		go func(id string, m ContainerMeta) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var in struct {
				RestartCount int
				State        struct {
					OOMKilled bool
					Health    *struct{ Status string }
				}
			}
			ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if e.docker(ictx, "GET", "/containers/"+id+"/json", &in) == nil {
				m.Restarts, m.OOMKilled = in.RestartCount, in.State.OOMKilled
				if in.State.Health != nil {
					m.Health = in.State.Health.Status
				}
			}
			mu.Lock()
			out[id] = m
			mu.Unlock()
		}(c.ID, m)
	}
	wg.Wait()
	return out, nil
}

// -------------------------------------------------------------- sys.listeners

// procRoot is overridden in tests.
var procRoot = "/proc"

type Listener struct {
	Proto     string `json:"proto"`
	Addr      string `json:"addr"`
	Port      int    `json:"port"`
	Exposure  string `json:"exposure"` // all | loopback | specific
	PID       int    `json:"pid,omitempty"`
	Process   string `json:"process,omitempty"`
	Container string `json:"container,omitempty"` // short id when the process runs in a container
	Service   string `json:"service,omitempty"`
}

const maxListeners = 512

func sysListeners(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	return discoverListeners(ctx)
}

func discoverListeners(ctx context.Context) ([]Listener, error) {
	type sock struct {
		l     Listener
		inode string
	}
	var socks []sock
	for _, f := range []struct{ file, proto, state string }{
		{"net/tcp", "tcp", "0A"}, {"net/tcp6", "tcp", "0A"}, {"net/udp", "udp", "07"}, {"net/udp6", "udp", "07"},
	} {
		b, err := os.ReadFile(filepath.Join(procRoot, f.file))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(line)
			if len(fs) < 10 || fs[3] != f.state {
				continue
			}
			ip, port, ok := parseProcAddr(fs[1])
			if !ok || (f.proto == "udp" && port == 0) {
				continue
			}
			socks = append(socks, sock{Listener{Proto: f.proto, Addr: ip.String(), Port: port, Exposure: exposure(ip)}, fs[9]})
		}
	}
	// Map socket inodes to processes.
	owner := map[string]int{}
	want := map[string]bool{}
	for _, s := range socks {
		want["socket:["+s.inode+"]"] = true
	}
	ents, _ := os.ReadDir(procRoot)
	scanned := 0
	for _, d := range ents {
		if ctx.Err() != nil || scanned > 20000 {
			break
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		scanned++
		fdDir := filepath.Join(procRoot, d.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			t, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err == nil && want[t] {
				if _, seen := owner[t]; !seen {
					owner[t] = pid
				}
			}
		}
	}
	seen := map[string]bool{}
	var out []Listener
	for _, s := range socks {
		l := s.l
		key := fmt.Sprintf("%s|%s|%d", l.Proto, l.Addr, l.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		if pid, ok := owner["socket:["+s.inode+"]"]; ok {
			l.PID = pid
			l.Process = readTrim(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
			l.Container = containerOf(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
		}
		l.Service = classify(l.Process, l.Proto, l.Port)
		if l.Exposure != "specific" { // 0.0.0.0 and :: (or 127.0.0.1 and ::1) of one process are one service
			twin := fmt.Sprintf("%s|%s|%d|%d", l.Proto, l.Exposure, l.Port, l.PID)
			if seen[twin] {
				continue
			}
			seen[twin] = true
		}
		out = append(out, l)
		if len(out) >= maxListeners {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto+out[i].Addr < out[j].Proto+out[j].Addr
	})
	return out, nil
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// parseProcAddr decodes "0100007F:0035" (little-endian per 32-bit word).
func parseProcAddr(s string) (net.IP, int, bool) {
	hp := strings.SplitN(s, ":", 2)
	if len(hp) != 2 {
		return nil, 0, false
	}
	port, err := strconv.ParseUint(hp[1], 16, 16)
	if err != nil {
		return nil, 0, false
	}
	h := hp[0]
	if len(h) != 8 && len(h) != 32 {
		return nil, 0, false
	}
	ip := make(net.IP, len(h)/2)
	for w := 0; w < len(h)/8; w++ {
		for b := 0; b < 4; b++ {
			v, err := strconv.ParseUint(h[w*8+b*2:w*8+b*2+2], 16, 8)
			if err != nil {
				return nil, 0, false
			}
			ip[w*4+3-b] = byte(v)
		}
	}
	if v4 := ip.To4(); v4 != nil && len(ip) == 16 && ip[10] == 0xff {
		ip = v4
	}
	return ip, int(port), true
}

func exposure(ip net.IP) string {
	switch {
	case ip.IsUnspecified():
		return "all"
	case ip.IsLoopback():
		return "loopback"
	}
	return "specific"
}

var ctrIDRE = regexp.MustCompile(`(?:docker-|/docker/|libpod-|/containerd/)([0-9a-f]{64})`)

func containerOf(cgroupFile string) string {
	if m := ctrIDRE.FindStringSubmatch(readTrim(cgroupFile)); m != nil {
		return m[1][:12]
	}
	return ""
}

var byProcess = map[string]string{
	"sshd": "SSH", "nginx": "Nginx", "caddy": "Caddy", "apache2": "Apache", "httpd": "Apache", "haproxy": "HAProxy", "traefik": "Traefik",
	"postgres": "PostgreSQL", "mysqld": "MySQL", "mariadbd": "MariaDB", "redis-server": "Redis", "valkey-server": "Valkey", "mongod": "MongoDB", "memcached": "Memcached",
	"dockerd": "Docker", "containerd": "containerd", "prometheus": "Prometheus", "node_exporter": "Node exporter", "grafana": "Grafana", "grafana-server": "Grafana",
	"named": "DNS (BIND)", "unbound": "DNS (Unbound)", "dnsmasq": "DNS (dnsmasq)", "systemd-resolve": "DNS (resolved)", "pihole-FTL": "Pi-hole", "AdGuardHome": "AdGuard Home",
	"smbd": "Samba", "nmbd": "Samba", "cupsd": "CUPS", "avahi-daemon": "mDNS", "chronyd": "NTP", "ntpd": "NTP", "master": "SMTP (Postfix)", "exim4": "SMTP (Exim)", "dovecot": "IMAP (Dovecot)",
	"cloudflared": "Cloudflare Tunnel", "tailscaled": "Tailscale", "jellyfin": "Jellyfin", "Plex Media Serv": "Plex", "mosquitto": "MQTT", "beam.smp": "RabbitMQ",
	"raynodes-contro": "RayNodes", "rpcbind": "RPC", "rpc.mountd": "NFS", "pveproxy": "Proxmox VE", "kubelet": "Kubernetes", "k3s-server": "k3s", "etcd": "etcd", "minio": "MinIO", "vaultwarden": "Vaultwarden",
}

var byPort = map[string]string{
	"tcp/22": "SSH", "tcp/25": "SMTP", "tcp/53": "DNS", "udp/53": "DNS", "tcp/80": "HTTP", "tcp/443": "HTTPS", "udp/123": "NTP", "tcp/139": "SMB", "tcp/445": "SMB", "tcp/631": "IPP",
	"tcp/993": "IMAPS", "tcp/1883": "MQTT", "tcp/2049": "NFS", "tcp/2283": "Immich", "tcp/2375": "Docker API (unencrypted!)", "tcp/2376": "Docker API (TLS)", "tcp/3000": "Web app (often Grafana)", "tcp/3306": "MySQL/MariaDB",
	"tcp/5432": "PostgreSQL", "tcp/5672": "RabbitMQ", "tcp/6379": "Redis", "tcp/6443": "Kubernetes API", "tcp/8006": "Proxmox VE", "tcp/8080": "HTTP (alt)", "tcp/8096": "Jellyfin", "tcp/8123": "Home Assistant",
	"tcp/8443": "HTTPS (alt)", "tcp/9000": "Web app (often Portainer/MinIO)", "tcp/9090": "Prometheus", "tcp/9100": "Node exporter", "tcp/9200": "Elasticsearch", "tcp/11211": "Memcached", "tcp/27017": "MongoDB",
	"tcp/32400": "Plex", "udp/51820": "WireGuard", "udp/41641": "Tailscale", "udp/5353": "mDNS",
}

func classify(process, proto string, port int) string {
	if s, ok := byProcess[process]; ok {
		return s
	}
	if s, ok := byPort[fmt.Sprintf("%s/%d", proto, port)]; ok {
		return s
	}
	return ""
}

// --------------------------------------------------------------- logs.collect

// LogFrame is one helper -> agent message of the logs.collect stream.
type LogFrame struct {
	Line   protocol.LogLine `json:"line"`
	Cursor string           `json:"cursor"`
}

// journalCommand is replaceable in tests (containers have no journald).
var journalCommand = "journalctl"

// SetJournalCommandForTest points logs.collect at a fake journalctl.
func SetJournalCommandForTest(path string) { journalCommand = path }

var cursorRE = regexp.MustCompile(`^[A-Za-z0-9=;]{1,512}$`)

func (p Policy) logPriority() int {
	if p.LogMinPriority == nil {
		return 4
	}
	v := *p.LogMinPriority
	if v < 0 {
		v = 0
	}
	if v > 7 {
		v = 7
	}
	return v
}

func logsCollect(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a struct {
		Cursor string `json:"cursor"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Cursor != "" && !cursorRE.MatchString(a.Cursor) {
		return nil, nil, errors.New("invalid cursor")
	}
	// The priority ceiling comes from the helper's own copy of the policy.
	// journalctl rejects --since together with --after-cursor; the
	// controller bounds backfill age (72 h) instead.
	argv := []string{"-f", "-o", "json", "--no-pager", "-p", "0.." + strconv.Itoa(e.Policy.logPriority())}
	if a.Cursor != "" {
		argv = append(argv, "--after-cursor", a.Cursor)
	} else {
		argv = append(argv, "-n", "0")
	}
	return nil, func(conn net.Conn) error {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cancelOnClose(conn, cancel)
		cmd := exec.CommandContext(cctx, journalCommand, argv...)
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		defer cmd.Wait()
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64<<10), 1<<20) // longer entries are skipped
		for sc.Scan() {
			f, ok := ParseJournalJSON(sc.Bytes())
			if !ok {
				continue
			}
			conn.SetWriteDeadline(time.Now().Add(2 * time.Minute)) // backpressure, not loss
			if err := frame.WriteJSON(conn, f); err != nil {
				return err
			}
		}
		return sc.Err()
	}, nil
}

// ParseJournalJSON converts one `journalctl -o json` record, redacting and
// truncating the message.
func ParseJournalJSON(b []byte) (LogFrame, bool) {
	var j map[string]json.RawMessage
	if json.Unmarshal(b, &j) != nil {
		return LogFrame{}, false
	}
	str := func(k string) string {
		var s string
		if json.Unmarshal(j[k], &s) == nil {
			return s
		}
		var bs []byte // binary fields are arrays of byte values
		var arr []int
		if json.Unmarshal(j[k], &arr) == nil {
			for _, v := range arr {
				bs = append(bs, byte(v))
			}
			return strings.ToValidUTF8(string(bs), "�")
		}
		return ""
	}
	cursor := str("__CURSOR")
	if cursor == "" {
		return LogFrame{}, false
	}
	us, _ := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64)
	prio, err := strconv.Atoi(str("PRIORITY"))
	if err != nil {
		prio = 6
	}
	unit := str("_SYSTEMD_UNIT")
	if c := str("CONTAINER_NAME"); c != "" {
		unit = "container:" + c
	}
	ident := str("SYSLOG_IDENTIFIER")
	if ident == "" {
		ident = str("_COMM")
	}
	msg := redact.Truncate(redact.String(str("MESSAGE")), protocol.MaxLogLine)
	return LogFrame{Cursor: cursor, Line: protocol.LogLine{
		TS: time.UnixMicro(us).UTC(), Priority: prio, Unit: redact.Truncate(unit, 128), Ident: redact.Truncate(ident, 64), Msg: msg,
	}}, true
}
