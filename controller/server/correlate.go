package server

// Deterministic incident correlation.
//
// Signals that start close together, or that involve the same device, are
// grouped into one incident. Two kinds of link exist:
//
//   - structural: the signals share a device (the device itself, a monitor
//     run from it, or a monitor declared to depend on it);
//   - temporal:   they started within correlateWindow of each other and
//     share nothing else.
//
// Each incident lists ranked "likely starting points" built from fixed
// rules (a device that went offline before signals that depend on it; the
// earliest signal). Confidence words describe how much of the incident a
// rule explains. Nothing here claims causation: the output says what is
// consistent with timing and declared dependencies, and says so.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/store"
)

const (
	correlateWindow   = 2 * time.Minute  // temporal link
	reopenWindow      = 10 * time.Minute // a resolved incident can absorb a relapse
	dependentLead     = time.Minute      // a dependent may start this much before the device is marked offline
	maxIncidentEvents = 100
	CorrelationNote   = "Ranked from timing and declared dependencies only. This shows what is consistent with the evidence, not proven cause."
)

type incEvent struct {
	Key        string   `json:"key"`
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`
	Nodes      []string `json:"nodes,omitempty"`
	Monitor    int64    `json:"monitor,omitempty"`
	AlertID    int64    `json:"alert_id,omitempty"`
	Cause      string   `json:"cause,omitempty"`
	Point      bool     `json:"point,omitempty"`
	At         int64    `json:"at"`
	ResolvedAt *int64   `json:"resolved_at,omitempty"`
	Link       string   `json:"link"` // first | structural | temporal
}

type hypothesis struct {
	Key        string   `json:"key"`
	Title      string   `json:"title"`
	Confidence string   `json:"confidence"` // high | medium | low
	Reasons    []string `json:"reasons"`
}

type incidentData struct {
	Events     []incEvent   `json:"events"`
	Dropped    int          `json:"dropped,omitempty"`
	Hypotheses []hypothesis `json:"hypotheses"`
	Grouping   string       `json:"grouping"` // structural | temporal | mixed | single
	Note       string       `json:"note"`
}

type incident struct {
	store.Incident
	data incidentData
}

func (in *incident) active() bool {
	for _, e := range in.data.Events {
		if !e.Point && e.ResolvedAt == nil {
			return true
		}
	}
	return false
}

func (in *incident) nodes() map[string]bool {
	m := map[string]bool{}
	for _, e := range in.data.Events {
		for _, n := range e.Nodes {
			m[n] = true
		}
	}
	return m
}

func (in *incident) lastStart() int64 {
	var t int64
	for _, e := range in.data.Events {
		if e.At > t {
			t = e.At
		}
	}
	return t
}

type correlator struct {
	mu     sync.Mutex
	loaded bool
	recent []*incident // open, plus recently resolved (for relapses)
	save   func(*store.Incident) error
	name   func(string) string
}

func newCorrelator() *correlator { return &correlator{} }

func (c *correlator) load(s *Server) {
	if c.loaded {
		return
	}
	c.loaded = true
	c.save = s.Store.SaveIncident
	c.name = s.hostname
	ins, err := s.Store.Incidents(true, 500)
	if err != nil {
		return
	}
	for i := len(ins) - 1; i >= 0; i-- {
		in := &incident{Incident: ins[i]}
		if json.Unmarshal(ins[i].Data, &in.data) == nil {
			c.recent = append(c.recent, in)
		}
	}
}

// observe adds a signal to the right incident (or starts one).
func (c *correlator) observe(s *Server, sig signal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load(s)
	c.apply(sig)
}

// apply is the pure core of observe (no store access besides c.save).
func (c *correlator) apply(sig signal) {
	at := sig.At.Unix()
	if sig.Open && !sig.Since.IsZero() && sig.Since.Before(sig.At) {
		at = sig.Since.Unix()
	}
	if !sig.Open {
		for _, in := range c.recent {
			for i := range in.data.Events {
				e := &in.data.Events[i]
				if e.Key == sig.Key && e.ResolvedAt == nil && !e.Point {
					e.ResolvedAt = &at
					c.finish(in, at)
					return
				}
			}
		}
		return
	}
	for _, in := range c.recent { // duplicate open: already tracked
		for _, e := range in.data.Events {
			if e.Key == sig.Key && e.ResolvedAt == nil && !e.Point {
				return
			}
		}
	}
	c.expire(at)
	var best *incident
	link := ""
	for i := len(c.recent) - 1; i >= 0; i-- {
		in := c.recent[i]
		ns := in.nodes()
		shared := false
		for _, n := range sig.Nodes {
			if ns[n] {
				shared = true
			}
		}
		if shared && (in.active() || in.ResolvedAt == nil || at-*in.ResolvedAt <= int64(reopenWindow/time.Second)) {
			best, link = in, "structural"
			break
		}
		if !sig.Point && link == "" && in.active() && at-in.lastStart() <= int64(correlateWindow/time.Second) {
			best, link = in, "temporal"
		}
	}
	if best == nil {
		if sig.Point {
			return // one-off events are evidence only; they never open an incident
		}
		best = &incident{Incident: store.Incident{OpenedAt: at}}
		link = "first"
		c.recent = append(c.recent, best)
	}
	if len(best.data.Events) >= maxIncidentEvents {
		best.data.Dropped++
	} else {
		ev := incEvent{Key: sig.Key, Title: clip(sig.Title, 200), Severity: sig.Severity, Nodes: sig.Nodes,
			Monitor: sig.Monitor, AlertID: sig.AlertID, Cause: sig.Cause, Point: sig.Point, At: at, Link: link}
		if sig.Point {
			ev.ResolvedAt = &at
		}
		best.data.Events = append(best.data.Events, ev)
	}
	best.ResolvedAt = nil // a relapse reopens
	c.finish(best, at)
}

// finish recomputes an incident's analysis and persists it.
func (c *correlator) finish(in *incident, at int64) {
	if !in.active() && in.ResolvedAt == nil {
		in.ResolvedAt = &at
	}
	in.UpdatedAt = at
	analyse(in, c.name)
	if b, err := json.Marshal(in.data); err == nil {
		in.Data = b
	}
	if c.save != nil {
		_ = c.save(&in.Incident)
	}
}

func (c *correlator) expire(now int64) {
	keep := c.recent[:0]
	for _, in := range c.recent {
		if in.ResolvedAt == nil || now-*in.ResolvedAt <= int64(reopenWindow/time.Second) {
			keep = append(keep, in)
		}
	}
	c.recent = keep
}

// analyse ranks starting points and writes the title. Pure function.
func analyse(in *incident, name func(string) string) {
	if name == nil {
		name = func(s string) string { return s }
	}
	d := &in.data
	evs := append([]incEvent(nil), d.Events...)
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].At < evs[j].At })
	d.Note = CorrelationNote
	d.Hypotheses = nil
	if len(evs) == 0 {
		return
	}
	// How later events joined. The event that opened the incident (link
	// "first") is skipped wherever it sorts: a later signal can carry an
	// earlier start time (a device's last-seen time).
	links := map[string]bool{}
	for _, e := range evs {
		if e.Link != "first" {
			links[e.Link] = true
		}
	}
	switch {
	case len(evs) == 1:
		d.Grouping = "single"
	case links["structural"] && links["temporal"]:
		d.Grouping = "mixed"
	case links["temporal"]:
		d.Grouping = "temporal"
	default:
		d.Grouping = "structural"
	}
	others := len(evs) - 1
	seen := map[string]bool{}
	// Rule 1: a device went offline and later signals involve it. One entry
	// per device: its current (unresolved) offline episode, else its first.
	pick := map[string]incEvent{}
	var devs []string
	for _, e := range evs {
		if e.Cause != "offline" || len(e.Nodes) == 0 {
			continue
		}
		p, ok := pick[e.Nodes[0]]
		switch {
		case !ok:
			devs = append(devs, e.Nodes[0])
			pick[e.Nodes[0]] = e
		case p.ResolvedAt != nil && e.ResolvedAt == nil:
			pick[e.Nodes[0]] = e
		}
	}
	for _, dev := range devs {
		e := pick[dev]
		dep := 0
		for _, o := range evs {
			if o.Key == e.Key || o.At < e.At-int64(dependentLead/time.Second) {
				continue
			}
			for _, n := range o.Nodes {
				if n == dev {
					dep++
					break
				}
			}
		}
		h := hypothesis{Key: e.Key, Title: name(dev) + " went offline"}
		h.Reasons = append(h.Reasons, "Stopped reporting at "+time.Unix(e.At, 0).UTC().Format("15:04:05 UTC")+".")
		switch {
		case others == 0:
			h.Confidence = "medium"
			h.Reasons = append(h.Reasons, "No other signal is involved yet.")
		case dep == others:
			h.Confidence = "high"
			h.Reasons = append(h.Reasons, fmt.Sprintf("All %d other signals involve this device and began after it went offline (or within a minute before).", others))
		case dep > 0:
			h.Confidence = "medium"
			h.Reasons = append(h.Reasons, fmt.Sprintf("%d of %d other signals involve this device and began after it.", dep, others))
		default:
			h.Confidence = "low"
			h.Reasons = append(h.Reasons, "No other signal in this incident involves this device.")
		}
		d.Hypotheses = append(d.Hypotheses, h)
		seen[e.Key] = true
		for _, o := range evs {
			if o.Cause == "offline" && len(o.Nodes) > 0 && o.Nodes[0] == dev {
				seen[o.Key] = true
			}
		}
	}
	// Rule 2: the earliest signal.
	first := evs[0]
	if !seen[first.Key] {
		h := hypothesis{Key: first.Key, Title: first.Title, Confidence: "low"}
		h.Reasons = append(h.Reasons, "Earliest signal in this incident.")
		if others > 0 {
			gap := evs[1].At - first.At
			h.Reasons = append(h.Reasons, fmt.Sprintf("Began %s before the next one.", (time.Duration(gap)*time.Second).String()))
			share := 0
			for _, o := range evs[1:] {
				if sharesNode(first, o) {
					share++
				}
			}
			if share == others && len(first.Nodes) > 0 {
				h.Confidence = "medium"
				h.Reasons = append(h.Reasons, "Every later signal involves the same device.")
			} else if share > 0 {
				h.Reasons = append(h.Reasons, fmt.Sprintf("%d of %d later signals involve the same device.", share, others))
			}
		}
		if d.Grouping == "temporal" {
			h.Reasons = append(h.Reasons, "These signals share no declared dependency; they are grouped only because they started within 2 minutes of each other.")
		}
		d.Hypotheses = append(d.Hypotheses, h)
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(d.Hypotheses, func(i, j int) bool { return rank[d.Hypotheses[i].Confidence] < rank[d.Hypotheses[j].Confidence] })
	top := d.Hypotheses[0]
	in.Title = top.Title
	if n := len(evs) - 1; n > 0 {
		in.Title += fmt.Sprintf(" (+%d related)", n)
	}
	in.Title = clip(in.Title, 200)
}

func sharesNode(a, b incEvent) bool {
	for _, x := range a.Nodes {
		for _, y := range b.Nodes {
			if x == y {
				return true
			}
		}
	}
	return false
}

// reconcile resolves incident events whose source is no longer active
// (alerts resolved while the controller was down, deleted monitors, a
// monitor that recovered before a restart).
func (s *Server) reconcileIncidents() {
	c := s.corr
	c.mu.Lock()
	defer c.mu.Unlock()
	c.load(s)
	now := s.now().Unix()
	for _, in := range c.recent {
		changed := false
		for i := range in.data.Events {
			e := &in.data.Events[i]
			if e.ResolvedAt != nil || e.Point {
				continue
			}
			if !s.eventStillActive(*e) {
				e.ResolvedAt = &now
				changed = true
			}
		}
		if changed {
			c.finish(in, now)
		}
	}
	c.expire(now)
}

func (s *Server) eventStillActive(e incEvent) bool {
	switch {
	case e.AlertID != 0:
		a, err := s.Store.GetAlert(e.AlertID)
		return err != nil || (a != nil && a.ResolvedAt == nil)
	case strings.HasPrefix(e.Key, "mon:"):
		parts := strings.SplitN(e.Key, ":", 3)
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		m, err := s.Store.Monitor(id)
		if err != nil {
			return true // unknown: keep
		}
		if m == nil || !m.Enabled {
			return false
		}
		src := ""
		if len(parts) == 3 {
			src = parts[2]
		}
		rs, err := s.Store.MonitorRecent(id, src, 1)
		return err != nil || len(rs) == 0 || !rs[0].Up
	}
	return true
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ins, err := s.Store.Incidents(r.URL.Query().Get("state") != "all", 200)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	out := []store.Incident{}
	for _, in := range ins {
		var d incidentData
		if json.Unmarshal(in.Data, &d) != nil {
			continue
		}
		// Only show incidents whose every device the user may monitor.
		ok := true
		for _, e := range d.Events {
			for _, n := range e.Nodes {
				if !s.can(rc.user, n, "monitor") {
					ok = false
				}
			}
		}
		if ok {
			out = append(out, in)
		}
	}
	writeJSON(w, 200, out)
}
