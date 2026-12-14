package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/probe"
	"github.com/raynodes/raynodes/redact"
)

const maxSources = 8

// ControllerProbeGuard vets every address the controller's own checks dial.
// It is a variable only so tests can reach httptest servers on loopback.
var ControllerProbeGuard probe.Guard = probe.ControllerGuard

func specOf(m store.Monitor) probe.Spec {
	c := m.Config
	return probe.Spec{Kind: m.Kind, Target: m.Target, TimeoutSec: m.TimeoutSec, ExpectStatus: m.ExpectStatus, Keyword: m.Keyword,
		JSONPath: c.JSONPath, JSONExpect: c.JSONExpect, DNSType: c.DNSType, DNSServer: c.DNSServer, DNSExpect: c.DNSExpect,
		Count: c.Count, MaxLossPct: c.MaxLossPct, DBKind: c.DBKind, Metrics: c.Metrics, MetricRule: c.MetricRule}
}

// validMonitor normalises and checks a monitor (never trusting the client).
func (s *Server) validMonitor(m *store.Monitor) error {
	m.Name = strings.TrimSpace(m.Name)
	m.PublicName = strings.TrimSpace(m.PublicName)
	if m.Name == "" || len(m.Name) > 80 || len(m.PublicName) > 80 {
		return errors.New("name required (max 80 chars)")
	}
	if d := m.Config.DependsOn; d != "" {
		if n, err := s.Store.GetNode(d); err != nil || n == nil {
			return errors.New("unknown device in depends on")
		}
	}
	if m.SLO != 0 && (m.SLO < 50 || m.SLO >= 100) {
		return errors.New("SLO must be between 50 and 99.999 %")
	}
	if m.Kind == "push" {
		m.Target, m.Sources = "", []string{}
		if m.IntervalSec == 0 {
			m.IntervalSec = 3600
		}
		if m.Config.Cron != "" {
			if _, err := cronParser.Parse(m.Config.Cron); err != nil {
				return errors.New("invalid cron expression")
			}
		}
		if m.IntervalSec < 60 || m.IntervalSec > 31*86400 || m.Config.GraceSec < 0 || m.Config.GraceSec > 86400 {
			return errors.New("expected every 1 min to 31 days, grace up to 24 h")
		}
		m.Config = store.MonitorConfig{Cron: m.Config.Cron, GraceSec: m.Config.GraceSec, DependsOn: m.Config.DependsOn}
		return nil
	}
	sp := specOf(*m)
	if err := sp.Validate(); err != nil {
		return err
	}
	// keep normalised values
	m.TimeoutSec = sp.TimeoutSec
	m.Config = store.MonitorConfig{JSONPath: sp.JSONPath, JSONExpect: sp.JSONExpect, DNSType: sp.DNSType, DNSServer: sp.DNSServer,
		DNSExpect: sp.DNSExpect, Count: sp.Count, MaxLossPct: sp.MaxLossPct, DBKind: sp.DBKind, DependsOn: m.Config.DependsOn, Metrics: sp.Metrics, MetricRule: sp.MetricRule}
	if m.IntervalSec == 0 {
		m.IntervalSec = 60
	}
	if m.IntervalSec < 20 || m.IntervalSec > 86400 || m.TimeoutSec >= m.IntervalSec {
		return errors.New("interval 20 s to 24 h, and longer than the timeout")
	}
	if len(m.Sources) > maxSources {
		return fmt.Errorf("at most %d locations", maxSources)
	}
	seen := map[string]bool{}
	var src []string
	for _, id := range m.Sources {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if n, err := s.Store.GetNode(id); err != nil || n == nil {
			return errors.New("unknown probe location")
		}
		src = append(src, id)
	}
	if src == nil {
		src = []string{}
	}
	m.Sources = src
	return nil
}

// runCheck performs one check from one location ("" = controller).
// unknown is true when the location could not run it (node offline).
func (s *Server) runCheck(ctx context.Context, m store.Monitor, source string) (r store.MonitorResult, unknown bool) {
	start := time.Now()
	var pr probe.Result
	spec := specOf(m)
	if m.Secret != "" {
		var cr probe.Credential
		plain, err := s.unseal(m.Secret, "monitor-auth")
		if err != nil || json.Unmarshal([]byte(plain), &cr) != nil {
			return store.MonitorResult{TS: start.Unix(), Source: source, Detail: "stored credentials cannot be decrypted"}, false
		}
		spec.Auth = &cr
	}
	if source == "" {
		pr = probe.Run(ctx, spec, ControllerProbeGuard)
	} else {
		_, raw, err := s.nodeOp(ctx, source, "system:uptime", "net.probe", spec, time.Duration(m.TimeoutSec+10)*time.Second)
		if err != nil {
			if errors.Is(err, ErrOffline) || strings.Contains(err.Error(), "did not respond") {
				return r, true
			}
			pr = probe.Result{Detail: redact.Truncate(err.Error(), 200)} // e.g. refused by node policy
		} else if json.Unmarshal(raw, &pr) != nil {
			return r, true
		}
		pr.Detail = redact.Truncate(redact.String(pr.Detail), 200) // node output is untrusted
	}
	return store.MonitorResult{TS: start.Unix(), Up: pr.Up, Ms: pr.Ms, Detail: pr.Detail, CertDays: pr.CertDays, Source: source,
		LossPct: pr.LossPct, JitterMs: pr.JitterMs, Metrics: boundMetrics(pr.Metrics, m.Config.Metrics)}, false
}

type monState struct {
	last      time.Time
	up        *bool
	fails     int
	certWarn  bool
	burnWarn  bool
	firstSeen time.Time
}

type monKey struct {
	id  int64
	src string
}

func (s *Server) hostname(id string) string {
	if id == "" {
		return "controller"
	}
	if n, err := s.Store.GetNode(id); err == nil && n != nil {
		return n.Hostname
	}
	return id
}

// RunUptime checks due monitors. A location is reported down after two
// consecutive failures (to avoid flapping on one lost packet).
func (s *Server) RunUptime(ctx context.Context) {
	states := map[monKey]*monState{}
	var mu sync.Mutex
	sem := make(chan struct{}, 32) // bound concurrent checks
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !s.modOn("uptime") {
			continue
		}
		ms, err := s.Store.Monitors()
		if err != nil {
			continue
		}
		now := time.Now()
		for _, m := range ms {
			if !m.Enabled {
				continue
			}
			if m.Kind == "push" {
				mu.Lock()
				st := states[monKey{m.ID, ""}]
				if st == nil {
					st = &monState{firstSeen: now}
					states[monKey{m.ID, ""}] = st
				}
				mu.Unlock()
				s.evalHeartbeat(m, st, &mu, now)
				continue
			}
			sources := append([]string{""}, m.Sources...)
			for _, src := range sources {
				k := monKey{m.ID, src}
				mu.Lock()
				st := states[k]
				if st == nil {
					st = &monState{}
					states[k] = st
				}
				due := now.Sub(st.last) >= time.Duration(m.IntervalSec)*time.Second
				if due {
					st.last = now
				}
				mu.Unlock()
				if !due {
					continue
				}
				go func(m store.Monitor, src string, st *monState) {
					sem <- struct{}{}
					defer func() { <-sem }()
					res, unknown := s.runCheck(ctx, m, src)
					if unknown {
						return
					}
					_ = s.Store.AddMonitorResult(m.ID, res)
					mu.Lock()
					defer mu.Unlock()
					s.transition(m, src, st, res)
					s.checkBurn(m, st)
				}(m, src, st)
			}
		}
	}
}

// transition updates state after a result and notifies on changes. Caller holds mu.
func (s *Server) transition(m store.Monitor, src string, st *monState, res store.MonitorResult) {
	if res.Up {
		st.fails = 0
	} else {
		st.fails++
	}
	var nowUp bool
	switch {
	case res.Up:
		nowUp = true
	case st.fails >= 2:
		nowUp = false
	default:
		return // single failure: wait for confirmation
	}
	where := ""
	if src != "" {
		where = " (from " + s.hostname(src) + ")"
	}
	if st.up != nil && *st.up != nowUp {
		sig := monSignal(m, src)
		if nowUp {
			sig.Title, sig.Message = m.Name+" is back up"+where, strings.TrimSpace(m.Target+" "+res.Detail)
		} else {
			sig.Open, sig.Severity = true, "critical"
			sig.Title, sig.Message = m.Name+" is down"+where, strings.TrimSpace(m.Target+": "+res.Detail)
		}
		go s.raise(sig)
		s.audit("system", "monitor."+map[bool]string{true: "up", false: "down"}[nowUp], m.Name+where, "success", res.Detail, "")
	}
	st.up = &nowUp
	if res.CertDays != nil {
		if *res.CertDays <= 14 && !st.certWarn {
			st.certWarn = true
			sig := monSignal(m, "")
			sig.Key, sig.Open, sig.NoIncid = fmt.Sprintf("cert:%d", m.ID), true, true
			sig.Title, sig.Message = fmt.Sprintf("TLS certificate for %s expires in %d days", m.Name, *res.CertDays), m.Target
			go s.raise(sig)
		} else if *res.CertDays > 14 {
			st.certWarn = false
		}
	}
}

// ---------------------------------------------------------------- SLOs

type sloView struct {
	Target        float64  `json:"target"`
	Uptime30d     *float64 `json:"uptime_30d"`
	BudgetLeftPct *float64 `json:"budget_left_pct"` // 100 = untouched, <0 = exhausted
	Burn1h        *float64 `json:"burn_1h"`         // multiple of the sustainable failure rate
	Checks30d     int      `json:"checks_30d"`
}

// fastBurn is the multi-window burn-rate threshold from the Google SRE
// workbook (2% of a 30-day budget consumed in one hour).
const fastBurn = 14.4

func (s *Server) slo(m store.Monitor, now time.Time) *sloView {
	if m.SLO <= 0 {
		return nil
	}
	v := &sloView{Target: m.SLO}
	days, _ := s.Store.MonitorDaily(m.ID, now.Add(-30*24*time.Hour).Unix()/86400)
	up, total := 0, 0
	for _, d := range days {
		up += d.Up
		total += d.Total
	}
	v.Checks30d = total
	allowed := 1 - m.SLO/100
	if total > 0 {
		u := float64(up) / float64(total) * 100
		v.Uptime30d = &u
		failed := 1 - float64(up)/float64(total)
		left := (1 - failed/allowed) * 100
		v.BudgetLeftPct = &left
	}
	res, _ := s.Store.MonitorResults(m.ID, now.Add(-time.Hour))
	if len(res) >= 3 {
		bad := 0
		for _, r := range res {
			if !r.Up {
				bad++
			}
		}
		b := float64(bad) / float64(len(res)) / allowed
		v.Burn1h = &b
	}
	return v
}

func (s *Server) checkBurn(m store.Monitor, st *monState) {
	v := s.slo(m, time.Now())
	if v == nil || v.Burn1h == nil {
		return
	}
	if *v.Burn1h >= fastBurn && !st.burnWarn {
		st.burnWarn = true
		sig := monSignal(m, "")
		sig.Key, sig.Open, sig.NoIncid = fmt.Sprintf("burn:%d", m.ID), true, true
		sig.Title = "Error budget burning fast: " + m.Name
		sig.Message = fmt.Sprintf("Failures in the last hour are %.0f× the rate the %.3g%% SLO allows; at this rate the 30-day budget is gone in about %.0f hours.", *v.Burn1h, m.SLO, 720 / *v.Burn1h)
		go s.raise(sig)
	} else if *v.Burn1h < fastBurn/2 {
		st.burnWarn = false
	}
}

// ------------------------------------------------------------ heartbeats

// lastFire returns the most recent cron time at or before t.
func lastFire(expr string, t time.Time) (time.Time, error) {
	sch, err := cronParser.Parse(expr)
	if err != nil {
		return time.Time{}, err
	}
	n1 := sch.Next(t)
	period := sch.Next(n1).Sub(n1)
	cur := t.Add(-2*period - time.Minute)
	var last time.Time
	for i := 0; i < 10000; i++ {
		nx := sch.Next(cur)
		if nx.After(t) || nx.IsZero() {
			break
		}
		last, cur = nx, nx
	}
	return last, nil
}

// heartbeatDeadline returns when the latest expected ping became overdue.
func heartbeatDeadline(m store.Monitor, lastPing, firstSeen, now time.Time) (overdueSince time.Time, overdue bool) {
	grace := time.Duration(m.Config.GraceSec) * time.Second
	if m.Config.Cron != "" {
		fire, err := lastFire(m.Config.Cron, now.Add(-grace))
		if err != nil || fire.IsZero() || fire.Before(firstSeen) {
			return time.Time{}, false
		}
		if lastPing.Before(fire.Add(-time.Minute)) {
			return fire.Add(grace), true
		}
		return time.Time{}, false
	}
	ref := lastPing
	if ref.IsZero() {
		ref = firstSeen
	}
	due := ref.Add(time.Duration(m.IntervalSec)*time.Second + grace)
	return due, now.After(due)
}

func (s *Server) evalHeartbeat(m store.Monitor, st *monState, mu *sync.Mutex, now time.Time) {
	last, _ := s.Store.LastMonitorResult(m.ID)
	var lastPing time.Time
	if last != nil {
		if last.Detail == missedDetail {
			// Already recorded as missed; find the real last ping for the deadline.
			if res, _ := s.Store.MonitorResults(m.ID, now.Add(-32*24*time.Hour)); len(res) > 0 {
				for i := len(res) - 1; i >= 0; i-- {
					if res[i].Detail != missedDetail {
						lastPing = time.Unix(res[i].TS, 0)
						break
					}
				}
			}
		} else {
			lastPing = time.Unix(last.TS, 0)
		}
	}
	mu.Lock()
	if !lastPing.IsZero() && lastPing.Before(st.firstSeen) {
		st.firstSeen = lastPing
	}
	first := st.firstSeen
	mu.Unlock()
	since, overdue := heartbeatDeadline(m, lastPing, first, now)
	if !overdue || (last != nil && last.Detail == missedDetail && last.TS >= since.Unix()) {
		return
	}
	_ = s.Store.AddMonitorResult(m.ID, store.MonitorResult{TS: now.Unix(), Detail: missedDetail})
	if last == nil || last.Up { // only notify on the up -> down edge
		msg := "No heartbeat received; one was expected by " + since.UTC().Format("2006-01-02 15:04 MST") + "."
		sig := monSignal(m, "")
		sig.Open, sig.Severity, sig.Title, sig.Message = true, "critical", m.Name+" missed its heartbeat", msg
		go s.raise(sig)
		s.audit("system", "monitor.down", m.Name, "success", "missed heartbeat", "")
	}
}

const missedDetail = "missed heartbeat"

func newPushToken() (token, hash string) {
	b := make([]byte, 32)
	rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, pushHash(token)
}

func pushHash(token string) string {
	h := sha256.Sum256([]byte("raynodes-push:" + token))
	return hex.EncodeToString(h[:])
}

var pushLimiter = struct {
	sync.Mutex
	last map[int64]time.Time
}{last: map[int64]time.Time{}}

// handlePush receives heartbeats: GET/POST /api/push/{token}?status=up|down&msg=…
// Unauthenticated by design; the 256-bit token is the credential and only
// its hash is stored.
func (s *Server) handlePush(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	if len(tok) != 43 {
		writeErr(w, 404, "unknown heartbeat")
		return
	}
	m, err := s.Store.MonitorByPushHash(pushHash(tok))
	if err != nil || m == nil || m.Kind != "push" {
		writeErr(w, 404, "unknown heartbeat")
		return
	}
	pushLimiter.Lock()
	if time.Since(pushLimiter.last[m.ID]) < 2*time.Second {
		pushLimiter.Unlock()
		writeErr(w, 429, "too many heartbeats")
		return
	}
	pushLimiter.last[m.ID] = time.Now()
	pushLimiter.Unlock()
	if !m.Enabled {
		writeJSON(w, 200, map[string]any{"ok": true, "paused": true})
		return
	}
	q := r.URL.Query()
	st := strings.ToLower(q.Get("status"))
	up := st == "" || st == "up" || st == "ok" || st == "success"
	if !up && st != "down" && st != "fail" && st != "error" {
		writeErr(w, 400, "status must be up or down")
		return
	}
	msg := redact.Truncate(redact.String(sanitizeLabel(q.Get("msg"))), 200)
	if msg == "" {
		msg = map[bool]string{true: "heartbeat received", false: "job reported failure"}[up]
	}
	ms, _ := strconv.ParseInt(q.Get("ms"), 10, 64)
	if ms < 0 || ms > 86400000 {
		ms = 0
	}
	res := store.MonitorResult{TS: time.Now().Unix(), Up: up, Ms: ms, Detail: msg}
	if err := s.Store.AddMonitorResult(m.ID, res); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	select {
	case s.pushEvents <- pushEvent{m: *m, res: res}:
	default: // notifier busy; the stored result still counts
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

type pushEvent struct {
	m   store.Monitor
	res store.MonitorResult
}

// ------------------------------------------------------------------ API

type locationView struct {
	Source   string               `json:"source"`
	Hostname string               `json:"hostname"`
	Last     *store.MonitorResult `json:"last"`
	Uptime24 *float64             `json:"uptime_24h"`
	AvgMs    int64                `json:"avg_ms"`
}

type monitorView struct {
	store.Monitor
	Up        *bool                 `json:"up"`
	Last      *store.MonitorResult  `json:"last"`
	Uptime24  *float64              `json:"uptime_24h"`
	Uptime7d  *float64              `json:"uptime_7d"`
	AvgMs     int64                 `json:"avg_ms"`
	Recent    []store.MonitorResult `json:"recent"`
	Locations []locationView        `json:"locations"`
	SLO       *sloView              `json:"slo_status,omitempty"`
	PushURL   string                `json:"push_url,omitempty"` // only right after creation/rotation
	HasAuth   bool                  `json:"has_auth"`
}

func (s *Server) handleMonitors(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ms, err := s.Store.Monitors()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	out := []monitorView{}
	now := time.Now()
	for _, m := range ms {
		out = append(out, s.monitorView(m, now))
	}
	writeJSON(w, 200, out)
}

func (s *Server) monitorView(m store.Monitor, now time.Time) monitorView {
	v := monitorView{Monitor: m, Recent: []store.MonitorResult{}, Locations: []locationView{}, HasAuth: m.Secret != ""}
	sources := []string{""}
	if m.Kind != "push" {
		sources = append(sources, m.Sources...)
	}
	stats, _ := s.Store.MonitorStats(m.ID, now.Add(-24*time.Hour))
	by := map[string]store.SourceStat{}
	var up24, n24 int
	var ms24 int64
	for _, x := range stats {
		by[x.Source] = x
		up24 += x.Up
		n24 += x.Total
		ms24 += x.MsSum
	}
	if n24 > 0 {
		p := float64(up24) / float64(n24) * 100
		v.Uptime24, v.AvgMs = &p, ms24/int64(n24)
	}
	// 7 days from the daily rollup (today's partial day included).
	if days, _ := s.Store.MonitorDaily(m.ID, now.Add(-6*24*time.Hour).Unix()/86400); len(days) > 0 {
		up, total := 0, 0
		for _, d := range days {
			up += d.Up
			total += d.Total
		}
		if total > 0 {
			p := float64(up) / float64(total) * 100
			v.Uptime7d = &p
		}
	}
	allUp, any := true, false
	for _, src := range sources {
		lv := locationView{Source: src, Hostname: s.hostname(src)}
		var last []store.MonitorResult
		if src == "" {
			last, _ = s.Store.MonitorRecent(m.ID, "", 60)
			v.Recent = last
		} else {
			last, _ = s.Store.MonitorRecent(m.ID, src, 1)
		}
		if len(last) > 0 {
			l := last[len(last)-1]
			lv.Last = &l
			any = true
			if !l.Up {
				allUp = false
			}
			if v.Last == nil || l.TS > v.Last.TS {
				v.Last = &l
			}
		}
		if x, ok := by[src]; ok && x.Total > 0 {
			p := float64(x.Up) / float64(x.Total) * 100
			lv.Uptime24, lv.AvgMs = &p, x.MsSum/int64(x.Total)
		}
		if m.Kind != "push" {
			v.Locations = append(v.Locations, lv)
		}
	}
	if any {
		v.Up = &allUp
	}
	v.SLO = s.slo(m, now)
	return v
}

func (s *Server) handleMonitorSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.Monitor
		Delete      bool              `json:"delete"`
		RotateToken bool              `json:"rotate_token"`
		Auth        *probe.Credential `json:"auth"`
		ClearAuth   bool              `json:"clear_auth"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Delete {
		if err := s.Store.DeleteMonitor(req.ID); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		s.audit(rc.user.Username, "monitor.delete", strconv.FormatInt(req.ID, 10), "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	m := req.Monitor
	var existing *store.Monitor
	if m.ID != 0 {
		var err error
		if existing, err = s.Store.Monitor(m.ID); err != nil || existing == nil {
			writeErr(w, 404, "no such monitor")
			return
		}
		m.PushHash = existing.PushHash
		m.Secret = existing.Secret
	}
	if a := req.Auth; a != nil && a.Bearer == "" && a.Username == "" && a.Password == "" {
		req.Auth = nil
	}
	if req.ClearAuth || m.Kind != "metrics" {
		m.Secret = ""
	}
	// Stored credentials never follow a changed destination: an edit that
	// moves the URL or locations must supply them again.
	if m.Secret != "" && req.Auth == nil && existing != nil && (existing.Target != m.Target || strings.Join(existing.Sources, ",") != strings.Join(m.Sources, ",")) {
		writeErr(w, 400, "re-enter the credentials when changing the URL or locations")
		return
	}
	if err := s.validMonitor(&m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.validMonitorAuth(&m, req.Auth); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Auth != nil && (req.Auth.Bearer != "" || req.Auth.Username != "" || req.Auth.Password != "") {
		b, _ := json.Marshal(req.Auth)
		sealed, err := s.seal(string(b), "monitor-auth")
		if err != nil {
			writeErr(w, 500, "cannot encrypt credentials")
			return
		}
		m.Secret = sealed
	}
	if ms, _ := s.Store.Monitors(); m.ID == 0 && len(ms) >= 200 {
		writeErr(w, 400, "at most 200 monitors")
		return
	}
	token := ""
	if m.Kind == "push" && (m.PushHash == "" || req.RotateToken) {
		token, m.PushHash = newPushToken()
	} else if m.Kind != "push" {
		m.PushHash = ""
	}
	if err := s.Store.SaveMonitor(&m); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	detail := m.Kind + " " + truncate(m.Target, 200)
	if len(m.Sources) > 0 {
		detail += " from " + strings.Join(m.Sources, ",")
	}
	s.audit(rc.user.Username, "monitor.save", m.Name, "success", detail, rc.ip)
	v := s.monitorView(m, time.Now())
	if token != "" {
		v.PushURL = s.cfg.PublicOrigin + "/api/push/" + token
	}
	writeJSON(w, 200, v)
}

// handleMonitorTest runs a check once without saving it, from the
// controller and every chosen location.
func (s *Server) handleMonitorTest(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.Monitor
		Auth *probe.Credential `json:"auth"`
	}
	if !decode(w, r, &req) {
		return
	}
	m := req.Monitor
	m.Secret = ""
	if err := s.validMonitorAuth(&m, req.Auth); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Auth != nil {
		b, _ := json.Marshal(req.Auth)
		if m.Secret, _ = s.seal(string(b), "monitor-auth"); m.Secret == "" {
			writeErr(w, 500, "cannot encrypt credentials")
			return
		}
	}
	if m.Kind == "push" {
		writeErr(w, 400, "heartbeat monitors are tested by sending a heartbeat")
		return
	}
	if err := s.validMonitor(&m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	out := []store.MonitorResult{}
	for _, src := range append([]string{""}, m.Sources...) {
		res, unknown := s.runCheck(r.Context(), m, src)
		if unknown {
			res = store.MonitorResult{TS: time.Now().Unix(), Source: src, Detail: "location offline"}
		}
		out = append(out, res)
	}
	writeJSON(w, 200, out)
}

// RunPushEvents applies heartbeat state transitions (pings arrive on HTTP
// goroutines; state lives with the uptime loop's notifier).
func (s *Server) runPushEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-s.pushEvents:
			res, _ := s.Store.MonitorResults(e.m.ID, time.Now().Add(-32*24*time.Hour))
			wasUp := true
			if len(res) >= 2 {
				wasUp = res[len(res)-2].Up
			}
			if wasUp != e.res.Up {
				sig := monSignal(e.m, "")
				if e.res.Up {
					sig.Title, sig.Message = e.m.Name+" is back up", e.res.Detail
				} else {
					sig.Open, sig.Severity, sig.Title, sig.Message = true, "critical", e.m.Name+" reported a failure", e.res.Detail
				}
				go s.raise(sig)
				s.audit("system", "monitor."+map[bool]string{true: "up", false: "down"}[e.res.Up], e.m.Name, "success", e.res.Detail, "")
			}
		}
	}
}

// monSignal is the base signal for a monitor seen from one location.
func monSignal(m store.Monitor, src string) signal {
	sig := signal{Key: fmt.Sprintf("mon:%d:%s", m.ID, src), Monitor: m.ID}
	if src != "" {
		sig.Nodes = append(sig.Nodes, src)
	}
	if d := m.Config.DependsOn; d != "" && d != src {
		sig.Nodes = append(sig.Nodes, d)
	}
	return sig
}

// validMonitorAuth checks credentials against the destination (probe
// validation refuses credentials over plain http to a non-loopback host).
func (s *Server) validMonitorAuth(m *store.Monitor, a *probe.Credential) error {
	if a == nil || m.Kind != "metrics" {
		return nil
	}
	sp := specOf(*m)
	sp.Auth = a
	return sp.Validate()
}

// boundMetrics keeps only selected, finite values (node output is untrusted).
func boundMetrics(got map[string]float64, want []string) map[string]float64 {
	if len(got) == 0 {
		return nil
	}
	out := map[string]float64{}
	for _, n := range want {
		if v, ok := got[n]; ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
			out[n] = v
		}
	}
	return out
}
