package ops

// sys.connections: a snapshot of established TCP connections, aggregated
// into edges between local processes and remote endpoints. It reads
// /proc/net/tcp{,6} and maps socket inodes to processes the same way as
// sys.listeners. It sends no payloads, only addresses, ports and process
// names, and its output is bounded.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func init() { rpcs["sys.connections"] = sysConnections }

type ConnEdge struct {
	Dir        string `json:"dir"` // in | out
	Process    string `json:"process,omitempty"`
	Container  string `json:"container,omitempty"`
	LocalPort  int    `json:"local_port"` // the service port for inbound edges, 0 for outbound
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"` // the remote service port for outbound edges, 0 for inbound
	Count      int    `json:"count"`
}

type ConnSnapshot struct {
	LocalIPs []string   `json:"local_ips"`
	Edges    []ConnEdge `json:"edges"`
	Sockets  int        `json:"sockets"`
	Dropped  int        `json:"dropped,omitempty"`
}

const (
	maxConnSockets = 4096
	maxConnEdges   = 256
)

func sysConnections(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	return collectConnections(ctx)
}

func collectConnections(ctx context.Context) (*ConnSnapshot, error) {
	listening := map[int]bool{}
	if ls, err := discoverListeners(ctx); err == nil {
		for _, l := range ls {
			if l.Proto == "tcp" {
				listening[l.Port] = true
			}
		}
	}
	type sock struct {
		lip   net.IP
		lport int
		rip   net.IP
		rport int
		inode string
	}
	var socks []sock
	snap := &ConnSnapshot{}
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		b, err := os.ReadFile(filepath.Join(procRoot, f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(line)
			if len(fs) < 10 || fs[3] != "01" { // ESTABLISHED
				continue
			}
			lip, lport, ok1 := parseProcAddr(fs[1])
			rip, rport, ok2 := parseProcAddr(fs[2])
			if !ok1 || !ok2 {
				continue
			}
			if len(socks) >= maxConnSockets {
				snap.Dropped++
				continue
			}
			socks = append(socks, sock{lip, lport, rip, rport, fs[9]})
		}
	}
	snap.Sockets = len(socks)
	want := map[string]bool{}
	ips := map[string]bool{}
	for _, s := range socks {
		want["socket:["+s.inode+"]"] = true
		if !s.lip.IsLoopback() {
			ips[s.lip.String()] = true
		}
	}
	owner := inodeOwners(ctx, want)
	type key struct {
		dir, proc, ctr, rip string
		lport, rport        int
	}
	agg := map[key]int{}
	for _, s := range socks {
		k := key{rip: s.rip.String()}
		if pid, ok := owner["socket:["+s.inode+"]"]; ok {
			k.proc = readTrim(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
			k.ctr = containerOf(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
		}
		if listening[s.lport] {
			k.dir, k.lport = "in", s.lport
		} else {
			k.dir, k.rport = "out", s.rport
		}
		agg[k]++
	}
	for k, n := range agg {
		snap.Edges = append(snap.Edges, ConnEdge{Dir: k.dir, Process: k.proc, Container: k.ctr, LocalPort: k.lport, RemoteIP: k.rip, RemotePort: k.rport, Count: n})
	}
	sort.Slice(snap.Edges, func(i, j int) bool {
		a, b := snap.Edges[i], snap.Edges[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return fmt.Sprint(a) < fmt.Sprint(b)
	})
	if len(snap.Edges) > maxConnEdges {
		snap.Dropped += len(snap.Edges) - maxConnEdges
		snap.Edges = snap.Edges[:maxConnEdges]
	}
	for ip := range ips {
		snap.LocalIPs = append(snap.LocalIPs, ip)
	}
	sort.Strings(snap.LocalIPs)
	if len(snap.LocalIPs) > 64 {
		snap.LocalIPs = snap.LocalIPs[:64]
	}
	return snap, nil
}

// inodeOwners maps "socket:[inode]" links to the first pid holding them.
func inodeOwners(ctx context.Context, want map[string]bool) map[string]int {
	owner := map[string]int{}
	ents, _ := os.ReadDir(procRoot)
	scanned := 0
	for _, d := range ents {
		if ctx.Err() != nil || scanned > 20000 || len(owner) == len(want) {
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
	return owner
}
