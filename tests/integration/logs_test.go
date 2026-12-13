package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/agentcore"
	"github.com/raynodes/raynodes/agent/ops"
)

// fakeJournal writes a journalctl stand-in that serves records from a file,
// honouring --after-cursor, then blocks like `journalctl -f`.
func fakeJournal(t *testing.T) (records string) {
	dir := t.TempDir()
	records = filepath.Join(dir, "records.jsonl")
	os.WriteFile(records, nil, 0o644)
	script := filepath.Join(dir, "journalctl")
	os.WriteFile(script, []byte(`#!/bin/sh
after=""; since=""
while [ $# -gt 0 ]; do [ "$1" = "--after-cursor" ] && after="$2"; [ "$1" = "--since" ] && since=1; shift; done
# Like the real journalctl:
if [ -n "$after" ] && [ -n "$since" ]; then echo "Please specify only one of --since=, --cursor=, and --after-cursor=." >&2; exit 1; fi
if [ -n "$after" ]; then
  awk -v c="\"__CURSOR\":\"$after\"" 'found{print} index($0,c){found=1}' `+records+`
else
  cat `+records+`
fi
exec sleep 3600
`), 0o755)
	ops.SetJournalCommandForTest(script)
	t.Cleanup(func() { ops.SetJournalCommandForTest("journalctl") })
	return records
}

func appendJournal(t *testing.T, file string, from, to int, msg func(int) string) {
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := from; i <= to; i++ {
		fmt.Fprintf(f, `{"__CURSOR":"s=1;i=%d","__REALTIME_TIMESTAMP":"%d","PRIORITY":"3","_SYSTEMD_UNIT":"app.service","SYSLOG_IDENTIFIER":"app","MESSAGE":%q}`+"\n",
			i, time.Now().UnixMicro(), msg(i))
	}
}

type logResp struct {
	Lines []struct {
		ID   int64
		Msg  string
		Unit string
	}
}

func TestLogCollectionEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("log collection is Linux-only")
	}
	records := fakeJournal(t)
	appendJournal(t, records, 1, 5, func(i int) string { return fmt.Sprintf("line %d failed, password=hunter2", i) })
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	px := newProxy(t, strings.TrimPrefix(e.ts.URL, "http://"))
	id, cfg := e.node(ctx, "logbox", ops.Policy{CollectLogs: true}, func(c *agentcore.Config) { c.ControllerURL = "http://" + px.addr })

	var r logResp
	waitFor(t, 15*time.Second, "5 log lines", func() bool {
		e.call("GET", "/api/logs?node="+id, nil, &r)
		return len(r.Lines) == 5
	})
	for _, l := range r.Lines {
		if strings.Contains(l.Msg, "hunter2") || !strings.Contains(l.Msg, "[REDACTED]") || l.Unit != "app.service" {
			t.Fatalf("line not redacted/labelled: %+v", l)
		}
	}
	if e.call("GET", "/api/logs?q=line+3", nil, &r); len(r.Lines) != 1 {
		t.Fatalf("search: %+v", r)
	}

	// Outage: new journal entries are delivered after reconnecting, exactly once.
	px.down.Store(true)
	px.cutAll()
	e.waitOnline(id, false)
	waitFor(t, 5*time.Second, "cursor saved", func() bool {
		b, _ := os.ReadFile(filepath.Join(cfg.StateDir, "logs.cursor"))
		return string(b) == "s=1;i=5"
	})
	appendJournal(t, records, 6, 8, func(i int) string { return fmt.Sprintf("during outage %d", i) })
	px.down.Store(false)
	e.waitOnline(id, true)
	waitFor(t, 20*time.Second, "8 lines after reconnect", func() bool {
		e.call("GET", "/api/logs?node="+id, nil, &r)
		return len(r.Lines) >= 8
	})
	time.Sleep(2 * time.Second)
	if e.call("GET", "/api/logs?node="+id, nil, &r); len(r.Lines) != 8 {
		t.Fatalf("duplicates or loss after resume: %d lines", len(r.Lines))
	}

	// Viewers cannot read logs (they may contain sensitive detail).
	if c := e.call("POST", "/api/users", map[string]string{"username": "viewer1", "new_password": "viewer-password-1", "role": "viewer", "password": adminPW}, nil); c != 200 {
		t.Fatalf("create viewer: %d", c)
	}
	v, _ := e.loginAs("viewer1", "viewer-password-1", "")
	var vr logResp
	if v.call("GET", "/api/logs", nil, &vr); len(vr.Lines) != 0 {
		t.Fatal("viewer read logs")
	}
	if c := v.call("GET", "/api/logs?node="+id, nil, nil); c != 403 {
		t.Fatalf("viewer node filter: %d", c)
	}

	// The controller can never start the internal collection op itself.
	if res := e.op(id, "logs.collect", map[string]string{}, adminPW); res.code == 200 {
		t.Fatal("internal op reachable from the API")
	}
	if res := e.op(id, "docker.meta", nil, adminPW); res.code == 200 {
		t.Fatal("internal op reachable from the API")
	}
}

func TestLogCollectionOffByDefault(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("log collection is Linux-only")
	}
	records := fakeJournal(t)
	appendJournal(t, records, 1, 3, func(i int) string { return "should not be collected" })
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := e.node(ctx, "quiet", ops.Policy{AllowAdmin: true})
	time.Sleep(3 * time.Second)
	var r logResp
	if e.call("GET", "/api/logs?node="+id, nil, &r); len(r.Lines) != 0 {
		t.Fatal("logs collected without node opt-in")
	}
}

func TestListeningServicesDiscovery(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := e.node(ctx, "scan", ops.Policy{})
	res := e.op(id, "sys.listeners", nil, "")
	if res.code != 200 {
		t.Fatalf("%d %s", res.code, res.raw)
	}
	port := e.ts.URL[strings.LastIndex(e.ts.URL, ":")+1:]
	if !strings.Contains(string(res.raw), `"port":`+port) || !strings.Contains(string(res.raw), `"exposure":"loopback"`) {
		t.Fatalf("controller test listener %s not discovered: %s", port, res.raw)
	}
}
