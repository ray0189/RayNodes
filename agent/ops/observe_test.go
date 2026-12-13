package ops

import (
	"encoding/json"
	"net"
	"runtime"
	"time"

	"context"
	"github.com/raynodes/raynodes/probe"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcAddr(t *testing.T) {
	ip, port, ok := parseProcAddr("0100007F:0035")
	if !ok || ip.String() != "127.0.0.1" || port != 53 {
		t.Fatal(ip, port)
	}
	ip, port, ok = parseProcAddr("00000000000000000000000000000000:01BB")
	if !ok || ip.String() != "::" || port != 443 || exposure(ip) != "all" {
		t.Fatal(ip, port)
	}
	ip, _, _ = parseProcAddr("00000000000000000000000001000000:0016")
	if ip.String() != "::1" || exposure(ip) != "loopback" {
		t.Fatal(ip)
	}
	if _, _, ok := parseProcAddr("zz:1"); ok {
		t.Fatal("bad input accepted")
	}
}

func TestDiscoverListenersFixture(t *testing.T) {
	root := t.TempDir()
	w := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(s), 0o644)
	}
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	w("net/tcp", hdr+
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1\n"+
		"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 2222 1\n"+
		"   2: 0100007F:9C40 0100007F:0016 01 00000000:00000000 00:00000000 00000000     0        0 3333 1\n")
	w("net/udp", hdr+"   0: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4444 2\n")
	w("100/comm", "sshd\n")
	w("200/comm", "postgres\n")
	w("200/cgroup", "0::/system.slice/docker-"+strings.Repeat("ab", 32)+".scope\n")
	os.MkdirAll(filepath.Join(root, "100/fd"), 0o755)
	os.MkdirAll(filepath.Join(root, "200/fd"), 0o755)
	os.Symlink("socket:[1111]", filepath.Join(root, "100/fd/3"))
	os.Symlink("socket:[2222]", filepath.Join(root, "200/fd/5"))
	old := procRoot
	procRoot = root
	defer func() { procRoot = old }()
	ls, err := discoverListeners(context.Background())
	if err != nil || len(ls) != 3 {
		t.Fatalf("%v %+v", err, ls)
	}
	if ls[0].Port != 22 || ls[0].Service != "SSH" || ls[0].Exposure != "all" || ls[0].PID != 100 {
		t.Fatalf("%+v", ls[0])
	}
	if ls[1].Port != 5432 || ls[1].Service != "PostgreSQL" || ls[1].Exposure != "loopback" || ls[1].Container != "abababababab" {
		t.Fatalf("%+v", ls[1])
	}
	if ls[2].Proto != "udp" || ls[2].Port != 51820 || ls[2].Service != "WireGuard" {
		t.Fatalf("%+v", ls[2])
	}
}

func TestParseJournalJSON(t *testing.T) {
	f, ok := ParseJournalJSON([]byte(`{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1765600000000000","PRIORITY":"3","_SYSTEMD_UNIT":"app.service","SYSLOG_IDENTIFIER":"app","MESSAGE":"db connect failed password=hunter2"}`))
	if !ok || f.Line.Priority != 3 || f.Line.Unit != "app.service" || strings.Contains(f.Line.Msg, "hunter2") || f.Line.TS.Unix() != 1765600000 {
		t.Fatalf("%+v", f)
	}
	f, ok = ParseJournalJSON([]byte(`{"__CURSOR":"c","MESSAGE":[104,105],"CONTAINER_NAME":"web"}`))
	if !ok || f.Line.Msg != "hi" || f.Line.Unit != "container:web" {
		t.Fatalf("%+v", f)
	}
	long := `{"__CURSOR":"c","MESSAGE":"` + strings.Repeat("x", 5000) + `"}`
	if f, _ := ParseJournalJSON([]byte(long)); len(f.Line.Msg) > 2100 {
		t.Fatal("not truncated")
	}
	if _, ok := ParseJournalJSON([]byte(`{"MESSAGE":"no cursor"}`)); ok {
		t.Fatal("cursorless record accepted")
	}
}

func TestLogPolicyCeiling(t *testing.T) {
	if (Policy{}).logPriority() != 4 {
		t.Fatal("default")
	}
	v := 99
	if (Policy{LogMinPriority: &v}).logPriority() != 7 {
		t.Fatal("clamp")
	}
	if (Policy{}).Allows("logs") {
		t.Fatal("log collection must be opt-in")
	}
}

func TestNetProbePolicy(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	args, _ := json.Marshal(map[string]any{"kind": "tcp", "target": ln.Addr().String()})
	if (Policy{}).Allows("probe") {
		t.Fatal("probing must be off by default")
	}
	e := &Executor{Policy: Policy{ProbeAllow: []string{"10.0.0.0/8"}}}
	r, err := netProbe(context.Background(), e, args)
	if err != nil || r.(probe.Result).Up {
		t.Fatalf("outside allow list: %+v %v", r, err)
	}
	e.Policy.ProbeAllow = []string{"127.0.0.0/8"}
	if r, err := netProbe(context.Background(), e, args); err != nil || !r.(probe.Result).Up {
		t.Fatalf("inside allow list: %+v %v", r, err)
	}
	bad, _ := json.Marshal(map[string]any{"target": "-f/etc/passwd"})
	if _, err := netTrace(context.Background(), e, bad); err == nil {
		t.Fatal("option injection accepted")
	}
}

func TestTracePathLoopback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	start := time.Now()
	hops, err := tracePath(context.Background(), net.ParseIP("127.0.0.1"), 10, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 1 || hops[0].Addr != "127.0.0.1" || hops[0].Ms == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("%+v", hops)
	}
}
