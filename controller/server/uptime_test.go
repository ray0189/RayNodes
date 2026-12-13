package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raynodes/raynodes/controller/notify"
	"github.com/raynodes/raynodes/controller/store"
)

func TestValidMonitorRejects(t *testing.T) {
	s := newTestServer(t)
	for _, m := range []store.Monitor{
		{Name: "x", Kind: "http", Target: "http://a/", IntervalSec: 10},
		{Name: "x", Kind: "http", Target: "http://a/", Sources: []string{"nope"}},
		{Name: "x", Kind: "push", Config: store.MonitorConfig{Cron: "every day"}},
		{Name: "x", Kind: "http", Target: "http://a/", SLO: 100},
		{Name: "", Kind: "tcp", Target: "a:1"},
	} {
		if s.validMonitor(&m) == nil {
			t.Errorf("accepted %+v", m)
		}
	}
	m := store.Monitor{Name: "ok", Kind: "dns", Target: "example.com", SLO: 99.9}
	if err := s.validMonitor(&m); err != nil || m.Config.DNSType != "A" || m.IntervalSec != 60 {
		t.Fatalf("%v %+v", err, m)
	}
}

func TestControllerChecksRefuseInternalAddresses(t *testing.T) {
	s := newTestServer(t)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer hs.Close()
	m := store.Monitor{Name: "meta", Kind: "http", Target: hs.URL, TimeoutSec: 5}
	r, unknown := s.runCheck(t.Context(), m, "")
	if unknown || r.Up || !strings.Contains(r.Detail, "loopback") {
		t.Fatalf("loopback probe allowed: %+v", r)
	}
	m.Target = "http://169.254.169.254/latest/meta-data/"
	if r, _ := s.runCheck(t.Context(), m, ""); r.Up || !strings.Contains(r.Detail, "link-local") {
		t.Fatalf("metadata probe allowed: %+v", r)
	}
}

func TestHeartbeatDeadlines(t *testing.T) {
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	m := store.Monitor{Kind: "push", IntervalSec: 3600, Config: store.MonitorConfig{GraceSec: 300}}
	if _, over := heartbeatDeadline(m, base, base, base.Add(64*time.Minute)); over {
		t.Fatal("overdue inside grace")
	}
	if _, over := heartbeatDeadline(m, base, base, base.Add(66*time.Minute)); !over {
		t.Fatal("not overdue after grace")
	}
	// cron: daily at 02:00, 10 min grace
	m.Config = store.MonitorConfig{Cron: "0 2 * * *", GraceSec: 600}
	first := base.Add(-48 * time.Hour)
	ping := time.Date(2026, 12, 2, 2, 1, 0, 0, time.UTC)
	if _, over := heartbeatDeadline(m, ping, first, time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)); over {
		t.Fatal("cron: ping after run counted as missing")
	}
	if _, over := heartbeatDeadline(m, ping, first, time.Date(2026, 12, 3, 2, 5, 0, 0, time.UTC)); over {
		t.Fatal("cron: overdue inside grace")
	}
	since, over := heartbeatDeadline(m, ping, first, time.Date(2026, 12, 3, 2, 11, 0, 0, time.UTC))
	if !over || !since.Equal(time.Date(2026, 12, 3, 2, 10, 0, 0, time.UTC)) {
		t.Fatalf("cron: missed run not detected: %v %v", since, over)
	}
	// a brand-new monitor is not overdue for runs before it existed
	if _, over := heartbeatDeadline(m, time.Time{}, time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC), time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)); over {
		t.Fatal("cron: new monitor flagged for earlier run")
	}
}

func TestPushHeartbeatEndToEnd(t *testing.T) {
	s := newTestServer(t)
	var mu sync.Mutex
	var evs []notify.Event
	s.alertGroupWait = 0
	s.emitHook = func(e notify.Event) { mu.Lock(); evs = append(evs, e); mu.Unlock() }
	ctx := t.Context()
	go s.runPushEvents(ctx)
	m := store.Monitor{Name: "nightly backup", Kind: "push", IntervalSec: 3600, Enabled: true}
	if err := s.validMonitor(&m); err != nil {
		t.Fatal(err)
	}
	tok, h := newPushToken()
	m.PushHash = h
	if err := s.Store.SaveMonitor(&m); err != nil {
		t.Fatal(err)
	}
	h2 := s.Handler()
	push := func(q string) int {
		pushLimiter.Lock()
		delete(pushLimiter.last, m.ID)
		pushLimiter.Unlock()
		w := httptest.NewRecorder()
		h2.ServeHTTP(w, httptest.NewRequest("POST", "/api/push/"+tok+q, nil))
		return w.Code
	}
	// Only the hash is stored.
	var stored string
	s.Store.DB().QueryRow(`SELECT push_hash FROM monitors WHERE id=?`, m.ID).Scan(&stored)
	if stored == tok || strings.Contains(stored, tok) {
		t.Fatal("token stored in clear")
	}
	w := httptest.NewRecorder()
	h2.ServeHTTP(w, httptest.NewRequest("GET", "/api/push/"+strings.Repeat("A", 43), nil))
	if w.Code != 404 {
		t.Fatalf("unknown token: %d", w.Code)
	}
	if c := push(""); c != 200 {
		t.Fatalf("push: %d", c)
	}
	// Rate limited.
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, httptest.NewRequest("GET", "/api/push/"+tok, nil))
	if w.Code != 429 {
		t.Fatalf("flood not limited: %d", w.Code)
	}
	if c := push("?status=fail&msg=disk+full+password%3Dhunter2"); c != 200 {
		t.Fatalf("fail push: %d", c)
	}
	waitFor := func(what string, f func() bool) {
		for i := 0; i < 200 && !f(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if !f() {
			t.Fatal(what)
		}
	}
	waitFor("failure alert", func() bool { mu.Lock(); defer mu.Unlock(); return len(evs) == 1 && evs[0].Kind == "alert.opened" })
	last, _ := s.Store.LastMonitorResult(m.ID)
	if last.Up || strings.Contains(last.Detail, "hunter2") {
		t.Fatalf("failure not stored/redacted: %+v", last)
	}
	push("")
	waitFor("resolved", func() bool { mu.Lock(); defer mu.Unlock(); return len(evs) == 2 && evs[1].Kind == "alert.resolved" })

	// Missed heartbeat: pretend the last ping was 2 h ago.
	s.Store.DB().Exec(`UPDATE monitor_results SET ts=ts-7200 WHERE monitor_id=?`, m.ID)
	st := &monState{firstSeen: time.Now().Add(-3 * time.Hour)}
	var smu sync.Mutex
	s.evalHeartbeat(m, st, &smu, time.Now())
	s.evalHeartbeat(m, st, &smu, time.Now().Add(time.Minute)) // no duplicate
	waitFor("missed alert", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(evs) == 3 && strings.Contains(evs[2].Title, "missed")
	})
	res, _ := s.Store.MonitorResults(m.ID, time.Now().Add(-time.Hour))
	if len(res) != 1 || res[0].Up {
		t.Fatalf("missed result: %+v", res)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if len(evs) != 3 {
		t.Fatalf("duplicate alerts: %+v", evs)
	}
	mu.Unlock()
}

func TestStatusPagePublicView(t *testing.T) {
	s := newTestServer(t)
	m := store.Monitor{Name: "db-internal-7", PublicName: "Database", Kind: "tcp", Target: "10.9.8.7:5432", IntervalSec: 60, TimeoutSec: 5, Enabled: true, SLO: 99.9}
	s.Store.SaveMonitor(&m)
	now := time.Now()
	for i := 0; i < 1000; i++ {
		s.Store.AddMonitorResult(m.ID, store.MonitorResult{TS: now.Add(-time.Duration(1000-i) * time.Minute).Unix(), Up: i%100 != 0, Ms: 3, Detail: "connected to 10.9.8.7"})
	}
	p := store.StatusPage{Slug: "acme", Title: "Acme status", Monitors: []int64{m.ID, m.ID}, Enabled: true}
	if err := s.validStatusPage(&p); err != nil || len(p.Monitors) != 1 {
		t.Fatal(err, p)
	}
	s.Store.SaveStatusPage(&p)
	h := s.Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/public/status/acme", nil))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, leak := range []string{"10.9.8.7", "5432", "db-internal", "connected", "tcp"} {
		if strings.Contains(body, leak) {
			t.Fatalf("public page leaks %q: %s", leak, body)
		}
	}
	var pp publicPage
	json.Unmarshal(w.Body.Bytes(), &pp)
	if len(pp.Monitors) != 1 || pp.Monitors[0].Name != "Database" || len(pp.Monitors[0].Days) != 90 || pp.Monitors[0].Uptime90d == nil || *pp.Monitors[0].Uptime90d != 99 {
		t.Fatalf("%+v", pp)
	}
	// SLO: 1% failures against a 0.1% budget -> budget exhausted (-900%).
	v := s.slo(m, now)
	if v == nil || v.BudgetLeftPct == nil || *v.BudgetLeftPct > -899 || *v.BudgetLeftPct < -901 {
		t.Fatalf("slo %+v", v)
	}
	// Disabled and unknown pages are 404.
	p.Enabled = false
	s.Store.SaveStatusPage(&p)
	publicCache.clear()
	for _, u := range []string{"/api/public/status/acme", "/api/public/status/nope", "/api/public/status/..%2f"} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", u, nil))
		if w.Code != 404 {
			t.Fatalf("%s: %d", u, w.Code)
		}
	}
}
