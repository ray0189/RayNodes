package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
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
		for _, a := range as {
			open[alertKey{a.RuleID, a.NodeID}] = a.ID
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
	for _, r := range rules {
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
				continue // no data (e.g. metric rule on an offline node)
			}
			if firing {
				if pending[k].IsZero() {
					pending[k] = now
				}
				if _, isOpen := open[k]; !isOpen && now.Sub(pending[k]) >= time.Duration(r.DurationSec)*time.Second {
					msg := fmt.Sprintf("%s on %s (%s)", r.Name, n.Hostname, value)
					if id, err := s.Store.OpenAlert(r.ID, n.ID, msg, now); err == nil {
						open[k] = id
						s.audit("system", "alert.open", n.ID, "success", msg, "")
						go s.notify("alert.opened", r, n, msg)
					}
				}
			} else {
				delete(pending, k)
				if id, isOpen := open[k]; isOpen {
					s.Store.ResolveAlert(id, now)
					delete(open, k)
					go s.notify("alert.resolved", r, n, r.Name+" resolved on "+n.Hostname)
				}
			}
		}
	}
	for k, id := range open { // rule deleted/disabled or node revoked
		if !live[k] {
			s.Store.ResolveAlert(id, now)
			delete(open, k)
		}
	}
}

func (s *Server) condition(r store.AlertRule, n *store.Node) (bool, string, bool) {
	ac := s.hub.get(n.ID)
	if r.Kind == "offline" {
		return ac == nil, "offline", true
	}
	if ac == nil {
		return false, "", false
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

// notify posts to the configured webhook. Compatible with Slack ("text") and
// Discord ("content") incoming webhooks as well as generic receivers.
func (s *Server) notify(event string, r store.AlertRule, n *store.Node, msg string) {
	hook := s.Store.Setting("webhook_url", "")
	if hook == "" {
		return
	}
	body, _ := json.Marshal(map[string]any{"event": event, "rule": r.Name, "node_id": n.ID, "hostname": n.Hostname, "message": msg,
		"at": s.now().UTC().Format(time.RFC3339), "text": "RayNodes: " + msg, "content": "RayNodes: " + msg})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", hook, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.log.Warn("webhook failed", "err", err)
		return
	}
	resp.Body.Close()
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
	switch req.Kind {
	case "offline", "cpu", "mem", "disk", "swap", "temp":
	default:
		writeErr(w, 400, "invalid kind")
		return
	}
	if req.Name == "" || req.DurationSec < 0 || req.DurationSec > 86400 {
		writeErr(w, 400, "invalid rule")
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
