package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

var unitRE = regexp.MustCompile(`^[A-Za-z0-9@._:\\-]{1,200}\.(service|timer|socket|target|mount|path)$`)

func init() {
	rpcs["sys.info"] = sysInfo
	rpcs["disk.info"] = diskInfo
	rpcs["net.info"] = netInfo
	rpcs["proc.list"] = procList
	rpcs["proc.kill"] = procKill
	rpcs["svc.list"] = svcList
	rpcs["svc.action"] = svcAction
	rpcs["logs.journal"] = logsJournal
	streams["logs.follow"] = logsFollow
	rpcs["pkg.updates"] = pkgUpdates
	rpcs["pkg.refresh"] = pkgRefresh
	streams["pkg.upgrade"] = pkgUpgrade
	rpcs["power.reboot"] = power("reboot")
	rpcs["power.shutdown"] = power("poweroff")
	rpcs["exec.run"] = execRun
}

func sysInfo(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	h, err := host.InfoWithContext(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"host": h, "go_arch": runtime.GOARCH, "capabilities": e.Policy.Caps()}
	if ci, err := cpu.InfoWithContext(ctx); err == nil && len(ci) > 0 {
		out["cpu_model"] = ci[0].ModelName
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		out["cpu_count"] = n
	}
	return out, nil
}

func diskInfo(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, p := range parts {
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil || u.Total == 0 {
			continue
		}
		out = append(out, map[string]any{"device": p.Device, "mount": p.Mountpoint, "fstype": p.Fstype, "total": u.Total, "used": u.Used, "free": u.Free, "inodes_used_pct": u.InodesUsedPercent})
	}
	return out, nil
}

func netInfo(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	ifs, err := gnet.InterfacesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	io, _ := gnet.IOCountersWithContext(ctx, true)
	ioBy := map[string]gnet.IOCountersStat{}
	for _, c := range io {
		ioBy[c.Name] = c
	}
	var ifaces []map[string]any
	for _, i := range ifs {
		var addrs []string
		for _, a := range i.Addrs {
			addrs = append(addrs, a.Addr)
		}
		c := ioBy[i.Name]
		ifaces = append(ifaces, map[string]any{"name": i.Name, "mac": i.HardwareAddr, "flags": i.Flags, "addrs": addrs, "rx": c.BytesRecv, "tx": c.BytesSent})
	}
	var listen []map[string]any
	if conns, err := gnet.ConnectionsWithContext(ctx, "inet"); err == nil {
		seen := map[string]bool{}
		for _, c := range conns {
			if c.Status != "LISTEN" {
				continue
			}
			k := fmt.Sprintf("%s:%d/%d", c.Laddr.IP, c.Laddr.Port, c.Pid)
			if seen[k] {
				continue
			}
			seen[k] = true
			name := ""
			if c.Pid > 0 {
				if p, err := process.NewProcessWithContext(ctx, c.Pid); err == nil {
					name, _ = p.NameWithContext(ctx)
				}
			}
			listen = append(listen, map[string]any{"addr": c.Laddr.IP, "port": c.Laddr.Port, "pid": c.Pid, "process": name})
		}
	}
	return map[string]any{"interfaces": ifaces, "listening": listen}, nil
}

func procList(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	ps, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	type pinfo struct {
		PID     int32   `json:"pid"`
		Name    string  `json:"name"`
		User    string  `json:"user"`
		CPU     float64 `json:"cpu"`
		RSS     uint64  `json:"rss"`
		Status  string  `json:"status"`
		Cmdline string  `json:"cmdline"`
	}
	out := make([]pinfo, 0, len(ps))
	for _, p := range ps {
		pi := pinfo{PID: p.Pid}
		pi.Name, _ = p.NameWithContext(ctx)
		pi.User, _ = p.UsernameWithContext(ctx)
		pi.CPU, _ = p.CPUPercentWithContext(ctx)
		if m, err := p.MemoryInfoWithContext(ctx); err == nil {
			pi.RSS = m.RSS
		}
		if st, err := p.StatusWithContext(ctx); err == nil && len(st) > 0 {
			pi.Status = st[0]
		}
		cl, _ := p.CmdlineWithContext(ctx)
		if len(cl) > 300 {
			cl = cl[:300] + "…"
		}
		pi.Cmdline = cl
		out = append(out, pi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RSS > out[j].RSS })
	if len(out) > 300 {
		out = out[:300]
	}
	return out, nil
}

func procKill(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		PID    int    `json:"pid"`
		Signal string `json:"signal"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.PID <= 1 || a.PID == syscall.Getpid() || a.PID == syscall.Getppid() {
		return nil, errors.New("refusing to signal this process")
	}
	sig := syscall.SIGTERM
	switch a.Signal {
	case "", "TERM":
	case "KILL":
		sig = syscall.SIGKILL
	case "HUP":
		sig = syscall.SIGHUP
	default:
		return nil, errors.New("signal must be TERM, KILL or HUP")
	}
	return map[string]bool{"ok": true}, syscall.Kill(a.PID, sig)
}

func requireLinux() error {
	if runtime.GOOS != "linux" {
		return errors.New("only supported on Linux nodes")
	}
	return nil
}

func svcList(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	out, _, err := runCmd(ctx, "systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		return nil, err
	}
	enabled := map[string]string{}
	if uf, _, err := runCmd(ctx, "systemctl", "list-unit-files", "--type=service", "--plain", "--no-legend", "--no-pager"); err == nil {
		for _, l := range strings.Split(uf, "\n") {
			if f := strings.Fields(l); len(f) >= 2 {
				enabled[f[0]] = f[1]
			}
		}
	}
	var svcs []map[string]string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		svcs = append(svcs, map[string]string{"unit": f[0], "load": f[1], "active": f[2], "sub": f[3], "description": strings.Join(f[4:], " "), "enabled": enabled[f[0]]})
	}
	return svcs, nil
}

func svcAction(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a struct{ Unit, Action string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if !unitRE.MatchString(a.Unit) {
		return nil, errors.New("invalid unit name")
	}
	switch a.Action {
	case "start", "stop", "restart", "reload", "enable", "disable":
	default:
		return nil, errors.New("invalid action")
	}
	if strings.HasPrefix(a.Unit, "raynodes-") && (a.Action == "stop" || a.Action == "disable") {
		return nil, errors.New("refusing to stop RayNodes itself remotely")
	}
	out, code, err := runCmd(ctx, "systemctl", "--no-ask-password", a.Action, "--", a.Unit)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("systemctl exited %d: %s", code, strings.TrimSpace(out))
	}
	return map[string]any{"ok": true}, nil
}

type journalArgs struct {
	Unit     string `json:"unit"`
	Lines    int    `json:"lines"`
	Priority string `json:"priority"`
	Grep     string `json:"grep"`
}

func (a *journalArgs) argv(follow bool) ([]string, error) {
	argv := []string{"--no-pager", "-o", "short-iso"}
	if a.Lines <= 0 || a.Lines > 5000 {
		a.Lines = 300
	}
	argv = append(argv, "-n", fmt.Sprint(a.Lines))
	if a.Unit != "" {
		if !unitRE.MatchString(a.Unit) && !unitRE.MatchString(a.Unit+".service") {
			return nil, errors.New("invalid unit name")
		}
		argv = append(argv, "-u", a.Unit)
	}
	if a.Priority != "" {
		if !regexp.MustCompile(`^[0-7]$|^(emerg|alert|crit|err|warning|notice|info|debug)$`).MatchString(a.Priority) {
			return nil, errors.New("invalid priority")
		}
		argv = append(argv, "-p", a.Priority)
	}
	if a.Grep != "" {
		if len(a.Grep) > 200 {
			return nil, errors.New("grep too long")
		}
		argv = append(argv, "--grep", a.Grep)
	}
	if follow {
		argv = append(argv, "-f")
	}
	return argv, nil
}

func logsJournal(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a journalArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	argv, err := a.argv(false)
	if err != nil {
		return nil, err
	}
	out, _, err := runCmd(ctx, "journalctl", argv...)
	return map[string]string{"text": out}, err
}

// cancelOnClose cancels ctx once the peer closes conn (reads hit EOF).
func cancelOnClose(conn net.Conn, cancel context.CancelFunc) {
	go func() {
		io.Copy(io.Discard, conn)
		cancel()
	}()
}

func logsFollow(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a journalArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	argv, err := a.argv(true)
	if err != nil {
		return nil, nil, err
	}
	return nil, func(conn net.Conn) error {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cancelOnClose(conn, cancel)
		return streamCmd(cctx, conn, nil, "journalctl", argv...)
	}, nil
}

func pkgUpdates(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if _, err := exec.LookPath("apt"); err != nil {
		return []any{}, nil
	}
	out, _, err := runCmd(ctx, "apt", "list", "--upgradable")
	if err != nil {
		return nil, err
	}
	var pk []map[string]any
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, "[upgradable from:") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		ns := strings.SplitN(f[0], "/", 2)
		suite := ""
		if len(ns) == 2 {
			suite = ns[1]
		}
		from := strings.TrimSuffix(f[len(f)-1], "]")
		pk = append(pk, map[string]any{"name": ns[0], "suite": suite, "version": f[1], "from": from, "security": strings.Contains(suite, "-security")})
	}
	return pk, nil
}

func pkgRefresh(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	out, code, err := runCmd(ctx, "apt-get", "update")
	if err == nil && code != 0 {
		err = fmt.Errorf("apt-get update exited %d", code)
	}
	return map[string]string{"output": out}, err
}

func pkgUpgrade(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a struct {
		SecurityOnly bool `json:"security_only"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	return nil, func(conn net.Conn) error {
		env := []string{"DEBIAN_FRONTEND=noninteractive"}
		if a.SecurityOnly {
			if _, err := exec.LookPath("unattended-upgrade"); err != nil {
				fmt.Fprintln(conn, "unattended-upgrades is not installed; install it for security-only upgrades")
				return err
			}
			return streamCmd(ctx, conn, env, "unattended-upgrade", "-v")
		}
		return streamCmd(ctx, conn, env, "apt-get", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade")
	}, nil
}

func power(action string) rpcFn {
	return func(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
		if err := requireLinux(); err != nil {
			return nil, err
		}
		go func() {
			time.Sleep(2 * time.Second)
			exec.Command("systemctl", action).Run()
		}()
		return map[string]string{"scheduled": action}, nil
	}
}

func execRun(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		Command    string `json:"command"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if strings.TrimSpace(a.Command) == "" || len(a.Command) > 16<<10 {
		return nil, errors.New("command must be 1..16384 bytes")
	}
	if a.TimeoutSec <= 0 || a.TimeoutSec > 3600 {
		a.TimeoutSec = 300
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(a.TimeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "/bin/sh", "-c", a.Command)
	if err := e.asUser(cmd); err != nil {
		return nil, err
	}
	cmd.Path, cmd.Args = "/bin/sh", []string{"/bin/sh", "-c", a.Command}
	var out cappedBuf
	cmd.Stdout, cmd.Stderr = &out, &out
	start := time.Now()
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code, err = ee.ExitCode(), nil
	}
	if cctx.Err() == context.DeadlineExceeded {
		code, err = -1, nil
		out.WriteString("\n[timed out]")
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"exit_code": code, "output": out.String(), "truncated": out.truncated, "duration_ms": time.Since(start).Milliseconds()}, nil
}
