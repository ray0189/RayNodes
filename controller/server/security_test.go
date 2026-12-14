package server

import (
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

func TestFIMBaselineAndChanges(t *testing.T) {
	r := newFlowRig(t)
	r.online("web")
	scan := []ops.FileState{
		{Path: "/etc/passwd", SHA256: "aa", Size: 10, Mode: "-rw-r--r--"},
		{Path: "/etc/hosts", SHA256: "bb", Size: 5, Mode: "-rw-r--r--"},
		{Path: "/etc/cron.d/backup", SHA256: "cc", Size: 5, Mode: "-rw-r--r--"},
	}
	evs := r.s.applyFIM("web", "web-host", scan)
	if len(evs) != 1 || evs[0].Kind != "fim.baseline" || len(r.take()) != 0 {
		t.Fatalf("baseline: %+v", evs)
	}
	if evs := r.s.applyFIM("web", "web-host", scan); len(evs) != 0 || len(r.take()) != 0 {
		t.Fatalf("unchanged scan produced %+v", evs)
	}
	scan2 := []ops.FileState{
		{Path: "/etc/passwd", SHA256: "a2", Size: 42, Mode: "-rw-r--r--"},
		{Path: "/etc/hosts", SHA256: "bb", Size: 5, Mode: "-rw-rw-rw-"},
		{Path: "/root/.ssh/authorized_keys", SHA256: "dd", Size: 80, Mode: "-rw-------"},
	}
	evs = r.s.applyFIM("web", "web-host", scan2)
	kinds := map[string]string{}
	for _, e := range evs {
		kinds[e.Subject] = e.Kind + " " + e.Detail
	}
	if !strings.HasPrefix(kinds["/etc/passwd"], "fim.changed content changed (10 → 42 bytes)") ||
		!strings.Contains(kinds["/etc/hosts"], "mode -rw-r--r-- → -rw-rw-rw-") ||
		!strings.HasPrefix(kinds["/root/.ssh/authorized_keys"], "fim.added") ||
		!strings.HasPrefix(kinds["/etc/cron.d/backup"], "fim.removed") {
		t.Fatalf("%v", kinds)
	}
	n := r.take()
	if len(n) != 1 || n[0].Kind != "security" || n[0].Severity != "critical" || !strings.Contains(n[0].Title, "4 watched files changed on web-host") {
		t.Fatalf("notification: %+v", n)
	}
	// Each change notifies once: the scan is the new baseline.
	if evs := r.s.applyFIM("web", "web-host", scan2); len(evs) != 0 {
		t.Fatalf("repeat: %+v", evs)
	}
}

func TestSSHLoginMonitoring(t *testing.T) {
	r := newFlowRig(t)
	r.online("web")
	now := r.now.Unix()
	// Backfill: learns sources, records events, notifies nothing.
	r.s.applyLogins("web", "web-host", []ops.LoginEvent{{TS: now - 3600, Result: "accepted", User: "deploy", From: "203.0.113.7", Method: "publickey"}}, true)
	if n := r.take(); len(n) != 0 {
		t.Fatalf("backfill notified: %+v", n)
	}
	r.s.applyLogins("web", "web-host", []ops.LoginEvent{
		{TS: now - 10, Result: "accepted", User: "deploy", From: "203.0.113.7", Method: "publickey"},
		{TS: now - 5, Result: "accepted", User: "deploy", From: "198.51.100.9", Method: "password"},
	}, false)
	n := r.take()
	if len(n) != 1 || !strings.Contains(n[0].Title, "first SSH login for deploy from 198.51.100.9") || n[0].Kind != "security" {
		t.Fatalf("new source: %+v", n)
	}
	var fails []ops.LoginEvent
	for i := 0; i < 25; i++ {
		fails = append(fails, ops.LoginEvent{TS: now - int64(i), Result: "invalid_user", User: "admin", From: "192.0.2.1"})
	}
	r.s.applyLogins("web", "web-host", fails, false)
	n = r.take()
	if len(n) != 1 || !strings.Contains(n[0].Title, "25 failed SSH logins") {
		t.Fatalf("brute force: %+v", n)
	}
	r.advance(5 * time.Minute)
	r.s.applyLogins("web", "web-host", fails[:3], false)
	if n := r.take(); len(n) != 0 {
		t.Fatalf("brute force repeated within the hour: %+v", n)
	}
	evs, _ := r.s.Store.SecurityEvents([]string{"web"}, "ssh.", 100)
	if len(evs) != 31 {
		t.Fatalf("events stored: %d", len(evs))
	}
}
