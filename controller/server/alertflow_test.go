package server

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raynodes/raynodes/controller/notify"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/controller/tsdb"
)

type flowRig struct {
	s   *Server
	mu  sync.Mutex
	evs []notify.Event
	now time.Time
}

func newFlowRig(t *testing.T) *flowRig {
	r := &flowRig{s: newTestServer(t), now: time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)}
	r.s.now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now }
	r.s.alertGroupWait = 0
	r.s.emitHook = func(e notify.Event) { r.mu.Lock(); r.evs = append(r.evs, e); r.mu.Unlock() }
	for _, id := range []string{"web", "db"} {
		if err := r.s.Store.CreateNode(&store.Node{ID: id, Hostname: id + "-host", PublicKey: []byte(id), CreatedAt: r.now}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *flowRig) advance(d time.Duration) { r.mu.Lock(); r.now = r.now.Add(d); r.mu.Unlock() }
func (r *flowRig) online(id string) {
	r.s.hub.mu.Lock()
	r.s.hub.m[id] = &agentConn{nodeID: id}
	r.s.hub.mu.Unlock()
}
func (r *flowRig) offline(id string) { r.s.hub.mu.Lock(); delete(r.s.hub.m, id); r.s.hub.mu.Unlock() }
func (r *flowRig) take() []notify.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.evs
	r.evs = nil
	return e
}

// offlineRuleOnly replaces the default rules with one offline rule.
func (r *flowRig) offlineRuleOnly(t *testing.T, escalate int) store.AlertRule {
	rs, _ := r.s.Store.AlertRules()
	for _, x := range rs {
		r.s.Store.DeleteAlertRule(x.ID)
	}
	rule := store.AlertRule{Name: "Device offline", Kind: "offline", NodeID: "*", Enabled: true, EscalateSec: escalate}
	if err := r.s.Store.SaveAlertRule(&rule); err != nil {
		t.Fatal(err)
	}
	return rule
}

func TestMaintenanceHoldsAndReleases(t *testing.T) {
	r := newFlowRig(t)
	r.offlineRuleOnly(t, 0)
	r.online("db")
	r.s.Store.AddMaintenance(&store.Maintenance{Name: "Kernel patching", Scope: "node:web", StartsAt: r.now.Unix(), EndsAt: r.now.Add(time.Hour).Unix()})
	pending, open := map[alertKey]time.Time{}, map[alertKey]int64{}
	r.s.evalAlerts(pending, open)
	if evs := r.take(); len(evs) != 0 {
		t.Fatalf("notified during maintenance: %+v", evs)
	}
	as, _ := r.s.Store.Alerts(true, 10)
	if len(as) != 1 || as[0].Suppressed != "maintenance: Kernel patching" {
		t.Fatalf("alert not recorded as suppressed: %+v", as)
	}
	// Window ends while the device is still down: the notification is sent then.
	r.advance(61 * time.Minute)
	r.s.evalAlerts(pending, open)
	evs := r.take()
	if len(evs) != 1 || evs[0].Kind != "alert.opened" || !strings.Contains(evs[0].Message, "after maintenance ended") {
		t.Fatalf("not released after window: %+v", evs)
	}
	if a, _ := r.s.Store.GetAlert(as[0].ID); a.Suppressed != "" {
		t.Fatalf("suppressed flag kept: %+v", a)
	}
	r.online("web")
	r.s.evalAlerts(pending, open)
	if evs := r.take(); len(evs) != 1 || evs[0].Kind != "alert.resolved" {
		t.Fatalf("resolve: %+v", evs)
	}

	// An alert that opens and resolves inside a window never notifies.
	r.s.Store.AddMaintenance(&store.Maintenance{Name: "All", Scope: "*", StartsAt: r.now.Unix(), EndsAt: r.now.Add(time.Hour).Unix()})
	r.s.flow.mwDirty = true
	r.offline("web")
	r.s.evalAlerts(pending, open)
	r.online("web")
	r.s.evalAlerts(pending, open)
	if evs := r.take(); len(evs) != 0 {
		t.Fatalf("silent window leaked: %+v", evs)
	}
}

func TestInhibitionByDependency(t *testing.T) {
	r := newFlowRig(t)
	m := store.Monitor{ID: 7, Name: "Shop", Kind: "http", Target: "https://shop.example/", Config: store.MonitorConfig{DependsOn: "web"}}
	if err := r.s.validMonitor(&m); err != nil || m.Config.DependsOn != "web" {
		t.Fatalf("validation dropped depends_on: %v %+v", err, m.Config)
	}
	hb := store.Monitor{Name: "Backup", Kind: "push", IntervalSec: 3600, Config: store.MonitorConfig{DependsOn: "db"}}
	if err := r.s.validMonitor(&hb); err != nil || hb.Config.DependsOn != "db" {
		t.Fatalf("heartbeat dropped depends_on: %v %+v", err, hb.Config)
	}
	bad := store.Monitor{Name: "x", Kind: "http", Target: "https://a.example/", Config: store.MonitorConfig{DependsOn: "nope"}}
	if r.s.validMonitor(&bad) == nil {
		t.Fatal("unknown depends_on accepted")
	}
	sig := monSignal(m, "")
	sig.Open, sig.Title, sig.Severity = true, "Shop is down", "critical"
	if why := r.s.raise(sig); why != "inhibited: web-host is offline" {
		t.Fatalf("not inhibited: %q", why)
	}
	if evs := r.take(); len(evs) != 0 {
		t.Fatalf("%+v", evs)
	}
	// Device returns but the shop is still down: now it is worth a page.
	r.online("web")
	r.s.releaseHeld()
	if evs := r.take(); len(evs) != 1 || evs[0].Title != "Shop is down" {
		t.Fatalf("not released: %+v", evs)
	}
	// Device-offline signals themselves are never inhibited.
	r.offline("db")
	if why := r.s.raise(signal{Key: "rule:1:db", Open: true, Title: "db offline", Cause: "offline", Nodes: []string{"db"}}); why != "" {
		t.Fatalf("offline signal inhibited: %q", why)
	}
}

func TestGrouping(t *testing.T) {
	r := newFlowRig(t)
	r.online("web")
	r.online("db")
	r.s.alertGroupWait = 100 * time.Millisecond
	for _, n := range []string{"a", "b", "c"} {
		r.s.raise(signal{Key: "mon:" + n, Open: true, Title: n + " is down", Severity: map[string]string{"b": "critical"}[n]})
	}
	r.s.raise(signal{Key: "mon:z", Title: "z is back up"})
	time.Sleep(400 * time.Millisecond)
	evs := r.take()
	if len(evs) != 2 {
		t.Fatalf("want 2 grouped events, got %+v", evs)
	}
	if evs[0].Title != "3 alerts opened" || evs[0].Severity != "critical" || strings.Count(evs[0].Message, "•") != 3 {
		t.Fatalf("digest: %+v", evs[0])
	}
	if evs[1].Title != "z is back up" {
		t.Fatalf("single event changed: %+v", evs[1])
	}
}

func TestEscalationAndAck(t *testing.T) {
	r := newFlowRig(t)
	r.offlineRuleOnly(t, 600)
	pending, open := map[alertKey]time.Time{}, map[alertKey]int64{}
	r.s.evalAlerts(pending, open) // both devices offline
	if evs := r.take(); len(evs) != 2 {
		t.Fatalf("opened: %+v", evs)
	}
	as, _ := r.s.Store.Alerts(true, 10)
	r.s.Store.AckAlert(as[0].ID, "alice", r.now)
	r.advance(9 * time.Minute)
	r.s.evalAlerts(pending, open)
	if evs := r.take(); len(evs) != 0 {
		t.Fatalf("escalated early: %+v", evs)
	}
	r.advance(2 * time.Minute)
	r.s.evalAlerts(pending, open)
	evs := r.take()
	if len(evs) != 1 || !strings.HasPrefix(evs[0].Title, "Escalated: ") || evs[0].Severity != "critical" {
		t.Fatalf("escalation: %+v", evs)
	}
	r.advance(time.Hour)
	r.s.evalAlerts(pending, open)
	if evs := r.take(); len(evs) != 0 {
		t.Fatalf("escalated twice: %+v", evs)
	}
}

func incData(t *testing.T, in *incident) incidentData {
	var d incidentData
	if err := json.Unmarshal(in.Data, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCorrelation(t *testing.T) {
	c := &correlator{loaded: true, name: func(s string) string { return s + "-host" }}
	t0 := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)
	c.apply(signal{Key: "rule:1:web", Open: true, Title: "Device offline on web-host", Cause: "offline", Nodes: []string{"web"}, At: t0.Add(25 * time.Second), Since: t0})
	c.apply(signal{Key: "mon:7:", Open: true, Title: "Shop is down", Nodes: []string{"web"}, At: t0.Add(30 * time.Second)})
	c.apply(signal{Key: "container.restarted:web:nginx", Open: true, Point: true, Title: "nginx restarted", Nodes: []string{"web"}, At: t0.Add(40 * time.Second)})
	if len(c.recent) != 1 {
		t.Fatalf("incidents: %d", len(c.recent))
	}
	in := c.recent[0]
	d := incData(t, in)
	if d.Events[0].At != t0.Unix() || !strings.Contains(d.Hypotheses[0].Reasons[0], "14:00:00") {
		t.Fatalf("offline time should be last seen: %+v", d.Events[0])
	}
	if len(d.Events) != 3 || d.Grouping != "structural" || d.Hypotheses[0].Confidence != "high" || d.Hypotheses[0].Title != "web-host went offline" {
		t.Fatalf("%+v", d)
	}
	if in.Title != "web-host went offline (+2 related)" || d.Note != CorrelationNote {
		t.Fatalf("title %q", in.Title)
	}
	// An unrelated signal 60 s later joins on timing only, lowering confidence.
	c.apply(signal{Key: "mon:9:", Open: true, Title: "Blog is down", At: t0.Add(60 * time.Second)})
	d = incData(t, c.recent[0])
	if d.Grouping != "mixed" || d.Hypotheses[0].Confidence != "medium" {
		t.Fatalf("mixed: %+v", d)
	}
	// A point event on an unrelated device never opens an incident.
	c.apply(signal{Key: "container.oom:db:x", Open: true, Point: true, Nodes: []string{"db"}, At: t0.Add(20 * time.Minute)})
	// Something 20 minutes later with no shared device is a new incident.
	c.apply(signal{Key: "mon:11:", Open: true, Title: "Mail is down", At: t0.Add(20 * time.Minute)})
	if len(c.recent) != 2 {
		t.Fatalf("want 2 incidents, have %d", len(c.recent))
	}
	d2 := incData(t, c.recent[1])
	if d2.Grouping != "single" || d2.Hypotheses[0].Confidence != "low" {
		t.Fatalf("single: %+v", d2)
	}
	// Resolve everything in the first incident; a relapse within 10 min reopens it.
	for _, k := range []string{"rule:1:web", "mon:7:", "mon:9:"} {
		c.apply(signal{Key: k, At: t0.Add(21 * time.Minute)})
	}
	if c.recent[0].ResolvedAt == nil {
		t.Fatal("not resolved")
	}
	c.apply(signal{Key: "mon:7:", Open: true, Title: "Shop is down", Nodes: []string{"web"}, At: t0.Add(25 * time.Minute)})
	if c.recent[0].ResolvedAt != nil || len(incData(t, c.recent[0]).Events) != 5 {
		t.Fatalf("relapse did not reopen: %+v", c.recent[0])
	}
	// The device flaps: still one starting point per device, using the current episode.
	c.apply(signal{Key: "rule:1:web", Open: true, Title: "Device offline on web-host", Cause: "offline", Nodes: []string{"web"}, At: t0.Add(26 * time.Minute)})
	n := 0
	for _, h := range incData(t, c.recent[0]).Hypotheses {
		if h.Title == "web-host went offline" {
			n++
			if !strings.Contains(h.Reasons[0], "14:26:00") {
				t.Fatalf("not the current episode: %+v", h)
			}
		}
	}
	if n != 1 {
		t.Fatalf("device listed %d times", n)
	}
	// Temporal-only grouping says so explicitly.
	c2 := &correlator{loaded: true}
	c2.apply(signal{Key: "a", Open: true, Title: "A down", At: t0})
	c2.apply(signal{Key: "b", Open: true, Title: "B down", At: t0.Add(time.Minute)})
	d3 := incData(t, c2.recent[0])
	if d3.Grouping != "temporal" || d3.Hypotheses[0].Confidence != "low" || !strings.Contains(strings.Join(d3.Hypotheses[0].Reasons, " "), "share no declared dependency") {
		t.Fatalf("temporal: %+v", d3)
	}
	for _, h := range append(d.Hypotheses, d3.Hypotheses...) {
		for _, r := range h.Reasons {
			if strings.Contains(strings.ToLower(r), "caused") {
				t.Fatalf("causal wording: %q", r)
			}
		}
	}
}

func TestRuleValidation(t *testing.T) {
	bad := []store.AlertRule{
		{Name: "x", Kind: "anomaly", Metric: "cpu; drop"},
		{Name: "x", Kind: "anomaly", Metric: "cpu", Threshold: 1},
		{Name: "x", Kind: "forecast", Metric: "cpu", Threshold: 7},
		{Name: "x", Kind: "forecast", Metric: "fs._.pct", Threshold: 365},
		{Name: "x", Kind: "cpu", Threshold: 90, EscalateSec: 10},
		{Name: " ", Kind: "cpu"},
	}
	for _, r := range bad {
		if validRule(&r) == "" {
			t.Errorf("accepted %+v", r)
		}
	}
	r := store.AlertRule{Name: "CPU unusual", Kind: "anomaly", Metric: "cpu"}
	if msg := validRule(&r); msg != "" || r.Threshold != 4 {
		t.Fatal(msg, r)
	}
}

// putHourly writes hourly and one-minute rows for one metric.
func putSeries(t *testing.T, s *Server, node, metric string, tier tsdb.Tier, ts int64, v float64) {
	data, err := tsdb.Encode(map[string]tsdb.Agg{metric: {v, v, v}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.ReplaceSeries(node, tier.ID, ts, data); err != nil {
		t.Fatal(err)
	}
}

func TestAnomalyAndForecastRules(t *testing.T) {
	r := newFlowRig(t)
	now := r.now // Wednesday 14:00 UTC
	// 28 days: CPU busy (60%) 09:00-17:00, quiet (10%) otherwise; disk
	// growing 1 point a day from 50%.
	for h := 28 * 24; h >= 1; h-- {
		ts := now.Add(-time.Duration(h) * time.Hour)
		cpu := 10.0
		if hr := ts.Hour(); hr >= 9 && hr < 17 {
			cpu = 60
		}
		cpu += float64(h%3) - 1
		data, _ := tsdb.Encode(map[string]tsdb.Agg{"cpu": {cpu, cpu, cpu}, "fs._.pct": {50 + float64(28*24-h)/24, 0, 0}})
		r.s.Store.ReplaceSeries("web", tsdb.Hour.ID, ts.Unix(), data)
	}
	if _, _, known := r.s.anomaly("web", "cpu", 4); known {
		t.Fatal("anomaly claimed without current data")
	}
	for i := 1; i <= 15; i++ {
		putSeries(t, r.s, "web", "cpu", tsdb.Min1, now.Add(-time.Duration(i)*time.Minute).Unix(), 61)
	}
	r.s.series = newSeriesCache() // current values are cached for a minute
	fire, msg, known := r.s.anomaly("web", "cpu", 4)
	if !known || fire {
		t.Fatalf("normal busy-hour CPU flagged: %v %q", fire, msg)
	}
	r.s.series = newSeriesCache()
	for i := 1; i <= 15; i++ {
		putSeries(t, r.s, "web", "cpu", tsdb.Min1, now.Add(-time.Duration(i)*time.Minute).Unix(), 97)
	}
	fire, msg, known = r.s.anomaly("web", "cpu", 4)
	if !known || !fire || !strings.Contains(msg, "above the typical") || !strings.Contains(msg, "hour-of-week") {
		t.Fatalf("spike not flagged: %v %q", fire, msg)
	}
	// Too little history: no claim.
	if _, _, known := r.s.anomaly("db", "cpu", 4); known {
		t.Fatal("anomaly without history")
	}
	// Disk: about 77% now, +1/day → about 23 days to full.
	fire, msg, known = r.s.forecast("web", "fs._.pct", 30)
	if !known || !fire || !strings.Contains(msg, "projected to reach 100%") {
		t.Fatalf("forecast 30d: %v %q", fire, msg)
	}
	if fire, _, _ := r.s.forecast("web", "fs._.pct", 7); fire {
		t.Fatal("7-day horizon fired for ~23 days")
	}
	fv := r.s.nodeForecasts("web", now)
	if len(fv) != 2 || fv[0].Label != "Disk /" || fv[0].Forecast.Status != "ok" || *fv[0].Forecast.Days < 20 || *fv[0].Forecast.Days > 26 {
		t.Fatalf("forecasts: %+v", fv)
	}
	if fv[1].Metric != "mem.pct" || fv[1].Forecast.Status != "insufficient-data" {
		t.Fatalf("mem forecast should refuse: %+v", fv[1])
	}
}

// The second device can have an earlier start (its last-seen time) than the
// device that opened the incident; grouping must still say "temporal".
func TestCorrelationGroupingOutOfOrder(t *testing.T) {
	in := &incident{data: incidentData{Events: []incEvent{
		{Key: "a", Nodes: []string{"n1"}, At: 100, Link: "first"},
		{Key: "b", Nodes: []string{"n2"}, At: 95, Link: "temporal"},
	}}}
	analyse(in, nil)
	if in.data.Grouping != "temporal" {
		t.Fatalf("grouping %q", in.data.Grouping)
	}
}
