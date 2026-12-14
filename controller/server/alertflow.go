package server

// Alert flow: every alert-like signal (alert rules, monitors, heartbeats,
// container events) passes through raise(), which
//
//  1. feeds the incident correlator,
//  2. suppresses the notification during a maintenance window or while a
//     device the signal depends on is offline (inhibition), and
//  3. groups notifications that arrive close together into one message.
//
// Suppressed alerts are still recorded and shown; only the notification is
// withheld. If the alert is still open when the window ends or the device
// returns, the notification is sent then.

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/raynodes/raynodes/controller/notify"
	"github.com/raynodes/raynodes/controller/store"
)

type signal struct {
	Key      string // stable identity, e.g. rule:3:<node>, mon:7:<source>
	Open     bool
	Title    string
	Message  string
	Severity string
	Nodes    []string // devices involved (for maintenance, inhibition, correlation)
	Monitor  int64
	AlertID  int64  // rule alerts: the stored alert row
	Cause    string // "offline" for a device-offline signal
	Point    bool   // one-off event (no resolve); evidence only
	NoIncid  bool   // notify only; never part of an incident
	At       time.Time
	Since    time.Time // when the condition actually began, if known earlier than At
}

const (
	defaultGroupWait = 20 * time.Second
	maxGroup         = 50
	maxHeld          = 5000
)

type alertFlow struct {
	mu      sync.Mutex
	held    map[string]heldSignal // open signals whose notification was withheld
	pending []notify.Event
	timer   *time.Timer

	mwMu    sync.Mutex
	mw      []store.Maintenance
	mwAt    time.Time
	mwDirty bool
}

type heldSignal struct {
	sig    signal
	reason string
}

func newAlertFlow() *alertFlow { return &alertFlow{held: map[string]heldSignal{}} }

// raise routes one signal. It returns why the notification was withheld
// ("" if it was sent or queued).
func (s *Server) raise(sig signal) string {
	if sig.At.IsZero() {
		sig.At = s.now()
	}
	if sig.Severity == "" {
		sig.Severity = "warning"
	}
	if !sig.NoIncid {
		s.corr.observe(s, sig)
	}
	f := s.flow
	if !sig.Open {
		f.mu.Lock()
		_, wasHeld := f.held[sig.Key]
		delete(f.held, sig.Key)
		f.mu.Unlock()
		if wasHeld {
			return "opened during suppression"
		}
		s.queue(sig.event(s, "alert.resolved"))
		return ""
	}
	reason := s.suppression(sig)
	if reason != "" {
		if !sig.Point {
			f.mu.Lock()
			if len(f.held) < maxHeld {
				f.held[sig.Key] = heldSignal{sig, reason}
			}
			f.mu.Unlock()
		}
		s.audit("system", "alert.suppressed", clip(sig.Title, 120), "success", reason, "")
		return reason
	}
	kind := "alert.opened"
	if sig.Point && strings.HasPrefix(sig.Key, "container.") {
		kind = strings.SplitN(sig.Key, ":", 2)[0] // container.oom / container.restarted
	}
	if sig.Point && strings.HasPrefix(sig.Key, "security.") {
		kind = "security"
	}
	if sig.Point && strings.HasPrefix(sig.Key, "backup.failed:") {
		kind = "backup.failed"
	}
	s.queue(sig.event(s, kind))
	return ""
}

func (sig signal) event(s *Server, kind string) notify.Event {
	e := notify.Event{Kind: kind, Title: sig.Title, Message: sig.Message, Severity: sig.Severity, At: sig.At}
	if kind == "alert.resolved" {
		e.Severity = "info"
	}
	if len(sig.Nodes) == 1 {
		e.NodeID = sig.Nodes[0]
		e.Hostname = s.hostname(sig.Nodes[0])
	}
	return e
}

// suppression reports why a signal's notification should be withheld now.
func (s *Server) suppression(sig signal) string {
	if name := s.inMaintenance(sig, s.now()); name != "" {
		return "maintenance: " + name
	}
	if sig.Cause == "offline" {
		return ""
	}
	for _, n := range sig.Nodes {
		if s.hub.get(n) == nil {
			if node, err := s.Store.GetNode(n); err == nil && node != nil && node.Status == "active" {
				return "inhibited: " + node.Hostname + " is offline"
			}
		}
	}
	return ""
}

// releaseHeld sends notifications for held signals whose reason has lapsed.
// Called from the alert loop.
func (s *Server) releaseHeld() {
	f := s.flow
	f.mu.Lock()
	var check []heldSignal
	for _, h := range f.held {
		check = append(check, h)
	}
	f.mu.Unlock()
	for _, h := range check {
		if s.suppression(h.sig) != "" {
			continue
		}
		f.mu.Lock()
		_, still := f.held[h.sig.Key]
		delete(f.held, h.sig.Key)
		f.mu.Unlock()
		if !still {
			continue
		}
		if h.sig.AlertID != 0 {
			_ = s.Store.SetAlertSuppressed(h.sig.AlertID, "")
		}
		e := h.sig.event(s, "alert.opened")
		e.Message = strings.TrimSpace(e.Message + " (Still open after " + strings.SplitN(h.reason, ":", 2)[0] + " ended.)")
		s.queue(e)
	}
}

// ------------------------------------------------------------- grouping

// queue sends now, or groups with others arriving within alertGroupWait.
func (s *Server) queue(e notify.Event) {
	if s.alertGroupWait <= 0 {
		s.emit(e)
		return
	}
	f := s.flow
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = append(f.pending, e)
	if len(f.pending) >= maxGroup {
		go s.flushGroup()
		return
	}
	if f.timer == nil {
		f.timer = time.AfterFunc(s.alertGroupWait, s.flushGroup)
	}
}

func (s *Server) flushGroup() {
	f := s.flow
	f.mu.Lock()
	evs := f.pending
	f.pending = nil
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	f.mu.Unlock()
	for _, e := range groupEvents(evs) {
		s.emit(e)
	}
}

var sevRank = map[string]int{"info": 0, "warning": 1, "critical": 2}

// groupEvents merges events of the same kind into one digest each.
func groupEvents(evs []notify.Event) []notify.Event {
	byKind := map[string][]notify.Event{}
	var order []string
	for _, e := range evs {
		if _, ok := byKind[e.Kind]; !ok {
			order = append(order, e.Kind)
		}
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}
	var out []notify.Event
	for _, k := range order {
		g := byKind[k]
		if len(g) == 1 {
			out = append(out, g[0])
			continue
		}
		d := notify.Event{Kind: k, At: g[0].At, Severity: "info"}
		hosts := map[string]bool{}
		var lines []string
		for _, e := range g {
			if sevRank[e.Severity] > sevRank[d.Severity] {
				d.Severity = e.Severity
			}
			hosts[e.NodeID] = true
			l := "• " + e.Title
			if e.Message != "" {
				l += ": " + e.Message
			}
			lines = append(lines, clip(l, 300))
		}
		verb := map[string]string{"alert.opened": "alerts opened", "alert.resolved": "alerts resolved"}[k]
		if verb == "" {
			verb = "events"
		}
		d.Title = fmt.Sprintf("%d %s", len(g), verb)
		if len(hosts) == 1 && g[0].NodeID != "" {
			d.NodeID, d.Hostname = g[0].NodeID, g[0].Hostname
			d.Title += " on " + g[0].Hostname
		}
		d.Message = strings.Join(lines, "\n")
		out = append(out, d)
	}
	return out
}

// --------------------------------------------------------- maintenance

func (s *Server) maintenances(now time.Time) []store.Maintenance {
	f := s.flow
	f.mwMu.Lock()
	defer f.mwMu.Unlock()
	if f.mwDirty || now.Sub(f.mwAt) > 30*time.Second || now.Before(f.mwAt) {
		if ms, err := s.Store.Maintenances(now.Add(-time.Minute)); err == nil {
			f.mw, f.mwAt, f.mwDirty = ms, now, false
		}
	}
	return f.mw
}

// inMaintenance returns the name of an active window covering sig.
func (s *Server) inMaintenance(sig signal, now time.Time) string {
	for _, m := range s.maintenances(now) {
		if now.Unix() < m.StartsAt || now.Unix() >= m.EndsAt {
			continue
		}
		switch {
		case m.Scope == "*":
			return m.Name
		case strings.HasPrefix(m.Scope, "monitor:"):
			if id, _ := strconv.ParseInt(m.Scope[8:], 10, 64); id != 0 && id == sig.Monitor {
				return m.Name
			}
		case strings.HasPrefix(m.Scope, "node:"):
			for _, n := range sig.Nodes {
				if n == m.Scope[5:] {
					return m.Name
				}
			}
		}
	}
	return ""
}

func (s *Server) handleMaintenance(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ms, err := s.Store.Maintenances(s.now())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if ms == nil {
		ms = []store.Maintenance{}
	}
	writeJSON(w, 200, ms)
}

const (
	maxMaintenance       = 100
	maxMaintenanceLength = 7 * 24 * time.Hour
	maxMaintenanceAhead  = 90 * 24 * time.Hour
)

func (s *Server) handleMaintenanceSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.Maintenance
		End bool `json:"end"`
	}
	if !decode(w, r, &req) {
		return
	}
	now := s.now()
	defer func() { s.flow.mwMu.Lock(); s.flow.mwDirty = true; s.flow.mwMu.Unlock() }()
	if req.End {
		if err := s.Store.EndMaintenance(req.ID, now); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		s.audit(rc.user.Username, "maintenance.end", strconv.FormatInt(req.ID, 10), "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	m := req.Maintenance
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" || utf8.RuneCountInString(m.Name) > 80 {
		writeErr(w, 400, "name is required (up to 80 characters)")
		return
	}
	if m.StartsAt == 0 {
		m.StartsAt = now.Unix()
	}
	start, end := time.Unix(m.StartsAt, 0), time.Unix(m.EndsAt, 0)
	switch {
	case start.Before(now.Add(-time.Minute)):
		writeErr(w, 400, "a window cannot start in the past")
		return
	case start.After(now.Add(maxMaintenanceAhead)):
		writeErr(w, 400, "a window can start at most 90 days ahead")
		return
	case !end.After(start) || end.Sub(start) > maxMaintenanceLength:
		writeErr(w, 400, "a window must end after it starts and last at most 7 days")
		return
	}
	switch {
	case m.Scope == "*":
	case strings.HasPrefix(m.Scope, "node:"):
		if n, err := s.Store.GetNode(m.Scope[5:]); err != nil || n == nil {
			writeErr(w, 400, "unknown device")
			return
		}
	case strings.HasPrefix(m.Scope, "monitor:"):
		id, _ := strconv.ParseInt(m.Scope[8:], 10, 64)
		if mon, err := s.Store.Monitor(id); err != nil || mon == nil {
			writeErr(w, 400, "unknown monitor")
			return
		}
	default:
		writeErr(w, 400, "invalid scope")
		return
	}
	if n, _ := s.Store.CountMaintenances(now); n >= maxMaintenance {
		writeErr(w, 400, "too many maintenance windows")
		return
	}
	m.ID, m.CreatedBy, m.CreatedAt = 0, rc.user.Username, now.Unix()
	if err := s.Store.AddMaintenance(&m); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(rc.user.Username, "maintenance.create", m.Scope, "success",
		fmt.Sprintf("%s: %s to %s", m.Name, start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339)), rc.ip)
	writeJSON(w, 200, m)
}

// ---------------------------------------------------------- escalation

// escalate re-notifies, as critical, alerts left unacknowledged longer than
// their rule's escalate_sec. Each alert escalates at most once.
func (s *Server) escalate(rules map[int64]store.AlertRule, now time.Time) {
	open, err := s.Store.Alerts(true, 10000)
	if err != nil {
		return
	}
	sort.Slice(open, func(i, j int) bool { return open[i].ID < open[j].ID })
	for _, a := range open {
		r, ok := rules[a.RuleID]
		if !ok || r.EscalateSec <= 0 || a.AckedAt != nil || a.EscalatedAt != nil || a.Suppressed != "" {
			continue
		}
		if now.Unix()-a.OpenedAt < int64(r.EscalateSec) {
			continue
		}
		if did, err := s.Store.MarkEscalated(a.ID, now); err != nil || !did {
			continue
		}
		mins := (now.Unix() - a.OpenedAt) / 60
		s.audit("system", "alert.escalate", a.NodeID, "success", a.Message, "")
		s.queue(notify.Event{Kind: "alert.opened", Severity: "critical", NodeID: a.NodeID, Hostname: s.hostname(a.NodeID), At: now,
			Title:   "Escalated: " + r.Name + " on " + s.hostname(a.NodeID),
			Message: fmt.Sprintf("%s. Open and unacknowledged for %d minutes.", a.Message, mins)})
	}
}

func (s *Server) handleAlertAck(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	a, err := s.Store.GetAlert(id)
	if err != nil || a == nil || !s.can(rc.user, a.NodeID, "monitor") {
		writeErr(w, 404, "not found")
		return
	}
	did, err := s.Store.AckAlert(id, rc.user.Username, s.now())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if did {
		s.audit(rc.user.Username, "alert.ack", a.NodeID, "success", a.Message, rc.ip)
	}
	writeJSON(w, 200, map[string]bool{"ok": did})
}
