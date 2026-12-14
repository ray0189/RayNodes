package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/controller/store"
)

type alertKey struct {
	rule int64
	node string
}

// RunAlerts evaluates alert rules every interval.
func (s *Server) RunAlerts(ctx context.Context, every time.Duration) {
	pending := map[alertKey]time.Time{}
	open := map[alertKey]int64{}
	if as, err := s.Store.Alerts(true, 10000); err == nil {
		rules := map[int64]store.AlertRule{}
		if rs, err := s.Store.AlertRules(); err == nil {
			for _, r := range rs {
				rules[r.ID] = r
			}
		}
		for _, a := range as {
			open[alertKey{a.RuleID, a.NodeID}] = a.ID
			if a.Suppressed != "" { // still owed a notification once the reason lapses
				r := rules[a.RuleID]
				s.flow.mu.Lock()
				s.flow.held[ruleKey(a.RuleID, a.NodeID)] = heldSignal{signal{Key: ruleKey(a.RuleID, a.NodeID), Open: true,
					Title: r.Name + " on " + s.hostname(a.NodeID), Message: a.Message, Severity: a.Severity,
					Nodes: []string{a.NodeID}, AlertID: a.ID, At: time.Unix(a.OpenedAt, 0)}, a.Suppressed}
				s.flow.mu.Unlock()
			}
		}
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.evalAlerts(pending, open)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func ruleKey(rule int64, node string) string {
	return "rule:" + strconv.FormatInt(rule, 10) + ":" + node
}

func (s *Server) evalAlerts(pending map[alertKey]time.Time, open map[alertKey]int64) {
	rules, err := s.Store.AlertRules()
	if err != nil {
		return
	}
	nodes, err := s.Store.ListNodes()
	if err != nil {
		return
	}
	now := s.now()
	live := map[alertKey]bool{}
	byID := map[int64]store.AlertRule{}
	for _, r := range rules { // one history read per device serves every rule
		if r.Enabled && r.Metric != "" {
			s.series.wantMetric(r.Metric)
		}
	}
	for _, r := range rules {
		byID[r.ID] = r
		if !r.Enabled {
			continue
		}
		for _, n := range nodes {
			if r.NodeID != "*" && r.NodeID != n.ID {
				continue
			}
			k := alertKey{r.ID, n.ID}
			live[k] = true
			firing, value, known := s.condition(r, n)
			if !known {
				continue // no data (e.g. metric rule on an offline node, or too little history)
			}
			if firing {
				if pending[k].IsZero() {
					pending[k] = now
				}
				if _, isOpen := open[k]; !isOpen && now.Sub(pending[k]) >= time.Duration(r.DurationSec)*time.Second {
					msg := fmt.Sprintf("%s on %s (%s)", r.Name, n.Hostname, value)
					sig := signal{Key: ruleKey(r.ID, n.ID), Open: true, Title: r.Name + " on " + n.Hostname, Message: value,
						Severity: alertSeverity(r), Nodes: []string{n.ID}, At: now}
					if r.Kind == "offline" {
						sig.Cause = "offline"
						if n.LastSeen != nil && n.LastSeen.Before(now) && now.Sub(*n.LastSeen) < 24*time.Hour {
							sig.Since = *n.LastSeen // when it actually went quiet
						}
					}
					reason := s.suppression(sig)
					if id, err := s.Store.OpenAlert(r.ID, n.ID, msg, sig.Severity, reason, now); err == nil {
						open[k] = id
						sig.AlertID = id
						s.audit("system", "alert.open", n.ID, "success", msg, "")
						s.raise(sig)
					}
				}
			} else {
				delete(pending, k)
				if id, isOpen := open[k]; isOpen {
					s.Store.ResolveAlert(id, now)
					delete(open, k)
					s.raise(signal{Key: ruleKey(r.ID, n.ID), Title: "Resolved: " + r.Name + " on " + n.Hostname,
						Message: r.Name + " resolved on " + n.Hostname, Nodes: []string{n.ID}, AlertID: id, At: now})
				}
			}
		}
	}
	for k, id := range open { // rule deleted/disabled or node revoked
		if !live[k] {
			s.Store.ResolveAlert(id, now)
			delete(open, k)
			s.raise(signal{Key: ruleKey(k.rule, k.node), Title: "Resolved: alert on " + s.hostname(k.node),
				Message: "The rule was removed or disabled, or the device was removed.", Nodes: []string{k.node}, AlertID: id, At: now})
		}
	}
	s.escalate(byID, now)
	s.releaseHeld()
	s.reconcileIncidents()
}

func (s *Server) condition(r store.AlertRule, n *store.Node) (bool, string, bool) {
	ac := s.hub.get(n.ID)
	if r.Kind == "offline" {
		return ac == nil, "offline", true
	}
	if ac == nil {
		return false, "", false
	}
	switch r.Kind {
	case "anomaly":
		return s.anomaly(n.ID, r.Metric, r.Threshold)
	case "forecast":
		return s.forecast(n.ID, r.Metric, r.Threshold)
	}
	ac.mu.Lock()
	m := ac.metrics
	ac.mu.Unlock()
	if m == nil {
		return false, "", false
	}
	pct := func(a, b uint64) float64 {
		if b == 0 {
			return 0
		}
		return float64(a) / float64(b) * 100
	}
	var v float64
	switch r.Kind {
	case "cpu":
		v = m.CPUPercent
	case "mem":
		v = pct(m.MemUsed, m.MemTotal)
	case "disk":
		v = pct(m.DiskUsed, m.DiskTotal)
	case "swap":
		v = pct(m.SwapUsed, m.SwapTotal)
	case "temp":
		if m.MaxTempC == nil {
			return false, "", false
		}
		v = *m.MaxTempC
	}
	unit := "%"
	if r.Kind == "temp" {
		unit = "°C"
	}
	return v >= r.Threshold, fmt.Sprintf("%.0f%s ≥ %.0f%s", v, unit, r.Threshold, unit), true
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	as, err := s.Store.Alerts(r.URL.Query().Get("state") != "all", 500)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	var out []store.Alert
	for _, a := range as {
		if s.can(rc.user, a.NodeID, "monitor") {
			out = append(out, a)
		}
	}
	if out == nil {
		out = []store.Alert{}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleAlertRules(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	rs, err := s.Store.AlertRules()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, rs)
}

func (s *Server) handleSaveAlertRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.AlertRule
		Delete bool `json:"delete"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Delete {
		s.Store.DeleteAlertRule(req.ID)
		s.audit(rc.user.Username, "alert_rule.delete", strconv.FormatInt(req.ID, 10), "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if msg := validRule(&req.AlertRule); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if req.NodeID == "" {
		req.NodeID = "*"
	}
	if err := s.Store.SaveAlertRule(&req.AlertRule); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(rc.user.Username, "alert_rule.save", req.Name, "success", "", rc.ip)
	writeJSON(w, 200, req.AlertRule)
}

func validWebhook(u string) bool {
	if u == "" {
		return true
	}
	p, err := url.Parse(u)
	return err == nil && p.Scheme == "https" && p.Host != ""
}

// validRule checks and normalises a rule; it returns a message on error.
func validRule(r *store.AlertRule) string {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 100 {
		return "a name is required (up to 100 characters)"
	}
	if r.DurationSec < 0 || r.DurationSec > 86400 {
		return "duration must be between 0 and 86400 seconds"
	}
	if r.EscalateSec != 0 && (r.EscalateSec < 300 || r.EscalateSec > 7*86400) {
		return "escalation must be off or between 5 minutes and 7 days"
	}
	switch r.Kind {
	case "offline", "cpu", "mem", "disk", "swap", "temp":
		r.Metric = ""
	case "anomaly":
		if !metricKeyRE.MatchString(r.Metric) {
			return "anomaly rules need a metric name such as cpu, load1 or mem.pct"
		}
		if r.Threshold == 0 {
			r.Threshold = 4
		}
		if r.Threshold < minAnomalyK || r.Threshold > maxAnomalyK {
			return "anomaly sensitivity must be between 3 and 10"
		}
	case "forecast":
		if !metricKeyRE.MatchString(r.Metric) || !strings.HasSuffix(r.Metric, ".pct") {
			return "forecast rules need a percentage metric such as fs._.pct or mem.pct"
		}
		if r.Threshold < 1 || r.Threshold > maxForecastDay {
			return "forecast horizon must be between 1 and 90 days"
		}
	default:
		return "invalid kind"
	}
	return ""
}
