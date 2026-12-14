package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/controller/notify"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
	"github.com/raynodes/raynodes/redact"
)

const (
	defaultLogRetentionDays = 14
	defaultLogQuotaMB       = 128
	maxLogBackfill          = 72 * time.Hour
)

// Per-node ingest limits (variables so tests can lower them).
var (
	nodeLogRate  = 300.0  // lines/s accepted per node, sustained
	nodeLogBurst = 5000.0 // bucket size
)

// handleLogs receives acknowledged log batches from one agent. A node is
// untrusted input: lines are re-redacted, truncated, time-clamped and
// rate-limited here regardless of what the agent did.
func (s *Server) handleLogs(ac *agentConn, st net.Conn) {
	tokens, last := nodeLogBurst, time.Now()
	for {
		st.SetReadDeadline(time.Now().Add(10 * time.Minute))
		var b protocol.LogBatch
		if err := frame.ReadJSON(st, &b, protocol.MaxLogFrame); err != nil {
			return
		}
		if len(b.Lines) > protocol.MaxLogBatch {
			return // protocol violation
		}
		if !s.modOn("logs") {
			b.Lines = nil // acknowledged and discarded: central logs are off
		}
		now := s.now()
		skew := time.Duration(0)
		if !b.AgentNow.IsZero() {
			skew = now.Sub(b.AgentNow)
		}
		t := time.Now()
		tokens += t.Sub(last).Seconds() * nodeLogRate
		if tokens > nodeLogBurst {
			tokens = nodeLogBurst
		}
		last = t
		rows := make([]store.LogRow, 0, len(b.Lines))
		dropped := b.Dropped
		for _, l := range b.Lines {
			if tokens < 1 {
				dropped++
				continue
			}
			tokens--
			ts := l.TS.Add(skew)
			if ts.After(now) {
				ts = now
			}
			if ts.Before(now.Add(-maxLogBackfill)) {
				continue
			}
			p := l.Priority
			if p < 0 || p > 7 {
				p = 6
			}
			rows = append(rows, store.LogRow{
				NodeID: ac.nodeID, TS: ts.UnixMilli(), Priority: p,
				Unit:  redact.Truncate(sanitizeLabel(l.Unit), 128),
				Ident: redact.Truncate(sanitizeLabel(l.Ident), 64),
				Msg:   redact.Truncate(redact.String(l.Msg), protocol.MaxLogLine),
			})
		}
		if dropped > 0 {
			rows = append(rows, store.LogRow{NodeID: ac.nodeID, TS: now.UnixMilli(), Priority: 4, Ident: "raynodes",
				Msg: fmt.Sprintf("%d log lines were dropped by the rate limit", dropped)})
		}
		if err := s.Store.InsertLogs(rows); err != nil {
			s.log.Warn("storing logs failed", "node", ac.nodeID, "err", err)
			return // no ack: the agent retries from its cursor
		}
		st.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := frame.WriteJSON(st, protocol.LogAck{Ack: b.Seq}); err != nil {
			return
		}
	}
}

// sanitizeLabel strips control characters from unit/identifier names.
func sanitizeLabel(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// RunLogRetention enforces the retention period and per-node quota.
func (s *Server) RunLogRetention(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.LogRetentionOnce()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) LogRetentionOnce() {
	days, _ := strconv.Atoi(s.Store.Setting("log_retention_days", ""))
	if days <= 0 || days > 365 {
		days = defaultLogRetentionDays
	}
	if _, err := s.Store.PurgeLogs(s.now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()); err != nil {
		s.log.Warn("log retention failed", "err", err)
	}
	mb, _ := strconv.Atoi(s.Store.Setting("log_quota_mb", ""))
	if mb <= 0 {
		mb = defaultLogQuotaMB
	}
	nodes, _ := s.Store.LogNodes()
	for _, n := range nodes {
		for i := 0; i < 100; i++ {
			used, err := s.Store.LogBytes(n)
			if err != nil || used <= int64(mb)<<20 {
				break
			}
			s.Store.TrimLogsOldest(n, 5000)
		}
	}
}

// logNodes lists nodes whose logs the user may read. Logs can contain
// sensitive operational detail, so this needs the same right as reading the
// journal on demand (admin capability on that node).
func (s *Server) logNodes(u *store.User, want string) []string {
	nodes, err := s.Store.ListNodes()
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range nodes {
		if (want == "" || n.ID == want) && s.can(u, n.ID, protocol.CapAdmin) {
			out = append(out, n.ID)
		}
	}
	return out
}

func (s *Server) handleLogSearch(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	q := r.URL.Query()
	nodes := s.logNodes(rc.user, q.Get("node"))
	if q.Get("node") != "" && len(nodes) == 0 {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	atoi := func(k string, def int64) int64 {
		v, err := strconv.ParseInt(q.Get(k), 10, 64)
		if err != nil {
			return def
		}
		return v
	}
	prio := int(atoi("prio", 7))
	if prio < 0 || prio > 7 {
		prio = 7
	}
	text := q.Get("q")
	if len(text) > 200 {
		writeErr(w, 400, "search text too long")
		return
	}
	rows, err := s.Store.SearchLogs(store.LogQuery{
		Nodes: nodes, From: atoi("from", 0), To: atoi("to", 0), MaxPrio: prio,
		Unit: q.Get("unit"), Text: text, BeforeID: atoi("before", 0), Limit: int(atoi("limit", 200)),
	})
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if rows == nil {
		rows = []store.LogRow{}
	}
	writeJSON(w, 200, map[string]any{"lines": rows})
}

func (s *Server) handleLogUnits(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	units, err := s.Store.LogUnits(s.logNodes(rc.user, r.URL.Query().Get("node")), s.now().Add(-7*24*time.Hour))
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if units == nil {
		units = []string{}
	}
	writeJSON(w, 200, map[string]any{"units": units})
}

// containerEvents compares consecutive samples and notifies on container
// restarts and OOM kills.
func (s *Server) containerEvents(ac *agentConn, prev, cur []containerState) {
	if len(prev) == 0 {
		return
	}
	old := map[string]containerState{}
	for _, c := range prev {
		old[c.ID] = c
	}
	for _, c := range cur {
		o, ok := old[c.ID]
		if !ok {
			continue
		}
		name := c.Name
		if name == "" {
			name = c.ID
		}
		var ev notify.Event
		restarted := c.Restarts != nil && o.Restarts != nil && *c.Restarts > *o.Restarts
		switch {
		case restarted && c.LastExitOOM:
			ev = notify.Event{Kind: "container.oom", Severity: "warning", Title: "Container " + name + " ran out of memory and restarted",
				Message: fmt.Sprintf("%s was killed at its memory limit and has restarted %d time(s) in total.", name, *c.Restarts)}
		case c.OOMKills > o.OOMKills:
			ev = notify.Event{Kind: "container.oom", Severity: "warning", Title: "Container " + name + " ran out of memory",
				Message: fmt.Sprintf("The kernel killed a process in %s (memory limit reached).", name)}
		case restarted:
			ev = notify.Event{Kind: "container.restarted", Severity: "warning", Title: "Container " + name + " restarted",
				Message: fmt.Sprintf("%s has restarted %d time(s) in total.", name, *c.Restarts)}
		default:
			continue
		}
		if n, err := s.Store.GetNode(ac.nodeID); err == nil && n != nil {
			ev.Title += " on " + n.Hostname
		}
		go s.raise(signal{Key: ev.Kind + ":" + ac.nodeID + ":" + name, Open: true, Point: true, Title: ev.Title, Message: ev.Message,
			Severity: ev.Severity, Nodes: []string{ac.nodeID}})
	}
}

type containerState struct {
	ID, Name    string
	Restarts    *int
	OOMKills    uint64
	LastExitOOM bool
}
