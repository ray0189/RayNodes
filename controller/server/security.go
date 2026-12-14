package server

// Security monitoring: file integrity (sec.fim) and SSH logins
// (sec.logins), collected by the controller from each online device. Both
// ops are controller-only (users cannot call them through the op API).
//
// File integrity: the first scan of a device becomes its baseline without
// notifications. Later scans report added, changed and removed files and
// then become the new baseline, so each change is notified once.
//
// SSH: successful logins from a (user, address) pair not seen before on that
// device notify; 20 or more failures within 10 minutes notify once an hour.
// The first read of a device's journal (the last 24 hours) only learns
// sources and records events, without notifying.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/store"
)

var (
	fimEvery    = 15 * time.Minute
	loginsEvery = 2 * time.Minute
)

const (
	bruteWindow    = 10 * time.Minute
	bruteThreshold = 20
	maxFIMNotify   = 10
)

// criticalFIM files are those whose change is a likely compromise signal.
var criticalFIM = []string{"/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/sudoers.d/", "authorized_keys", "/etc/ld.so.preload", "/etc/pam.d/"}

type secState struct {
	mu        sync.Mutex
	lastFIM   map[string]time.Time
	lastLogin map[string]time.Time
	brute     map[string]time.Time
}

func (s *Server) RunSecurity(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		s.securityOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// securityOnce runs whichever collectors are due on each online device.
func (s *Server) securityOnce(ctx context.Context) {
	if !s.modOn("security") {
		return
	}
	st := &s.sec
	st.mu.Lock()
	if st.lastFIM == nil {
		st.lastFIM, st.lastLogin, st.brute = map[string]time.Time{}, map[string]time.Time{}, map[string]time.Time{}
	}
	st.mu.Unlock()
	nodes, err := s.Store.ListNodes()
	if err != nil {
		return
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, n := range nodes {
		if n.Status != "active" || s.hub.get(n.ID) == nil {
			continue
		}
		now := s.now()
		st.mu.Lock()
		dueF := now.Sub(st.lastFIM[n.ID]) >= fimEvery
		dueL := now.Sub(st.lastLogin[n.ID]) >= loginsEvery
		if dueF {
			st.lastFIM[n.ID] = now
		}
		if dueL {
			st.lastLogin[n.ID] = now
		}
		st.mu.Unlock()
		if !dueF && !dueL {
			continue
		}
		wg.Add(1)
		go func(id, host string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if dueF {
				s.collectFIM(ctx, id, host)
			}
			if dueL {
				s.collectLogins(ctx, id, host)
			}
		}(n.ID, n.Hostname)
	}
	wg.Wait()
}

func isCriticalFIM(p string) bool {
	for _, c := range criticalFIM {
		if strings.Contains(p, c) {
			return true
		}
	}
	return false
}

func (s *Server) collectFIM(ctx context.Context, node, host string) { s.collectFIMErr(ctx, node, host) }

func (s *Server) collectFIMErr(ctx context.Context, node, host string) error {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	_, raw, err := s.nodeOp(cctx, node, "controller", "sec.fim", nil, 2*time.Minute)
	if err != nil {
		return err
	}
	var cur []ops.FileState
	if json.Unmarshal(raw, &cur) != nil {
		return errors.New("invalid scan result from the device")
	}
	s.applyFIM(node, host, cur)
	return nil
}

// applyFIM compares a scan with the stored baseline, records and notifies
// changes, and stores the scan as the new baseline.
func (s *Server) applyFIM(node, host string, cur []ops.FileState) []store.SecurityEvent {
	prev, err := s.Store.FIMState(node)
	if err != nil {
		return nil
	}
	now := s.now().Unix()
	next := make([]store.FileState, 0, len(cur))
	seen := map[string]bool{}
	var evs []store.SecurityEvent
	for _, f := range cur {
		if len(f.Path) > 512 {
			continue
		}
		fs := store.FileState{Path: f.Path, SHA256: f.SHA256, Size: f.Size, Mode: f.Mode, UID: f.UID, GID: f.GID, MTime: f.MTime}
		next = append(next, fs)
		seen[f.Path] = true
		if len(prev) == 0 {
			continue
		}
		p, ok := prev[f.Path]
		switch {
		case !ok:
			evs = append(evs, store.SecurityEvent{NodeID: node, TS: now, Kind: "fim.added", Subject: f.Path, Detail: fmt.Sprintf("new file, %d bytes, %s, owner %d:%d", f.Size, f.Mode, f.UID, f.GID)})
		case p.SHA256 != f.SHA256 || p.Mode != f.Mode || p.UID != f.UID || p.GID != f.GID:
			var what []string
			if p.SHA256 != f.SHA256 {
				what = append(what, fmt.Sprintf("content changed (%d → %d bytes)", p.Size, f.Size))
			}
			if p.Mode != f.Mode {
				what = append(what, "mode "+p.Mode+" → "+f.Mode)
			}
			if p.UID != f.UID || p.GID != f.GID {
				what = append(what, fmt.Sprintf("owner %d:%d → %d:%d", p.UID, p.GID, f.UID, f.GID))
			}
			evs = append(evs, store.SecurityEvent{NodeID: node, TS: now, Kind: "fim.changed", Subject: f.Path, Detail: strings.Join(what, "; ")})
		}
	}
	if len(prev) > 0 {
		for p := range prev {
			if !seen[p] {
				evs = append(evs, store.SecurityEvent{NodeID: node, TS: now, Kind: "fim.removed", Subject: p, Detail: "file no longer present"})
			}
		}
	} else if len(next) > 0 {
		evs = append(evs, store.SecurityEvent{NodeID: node, TS: now, Kind: "fim.baseline", Subject: fmt.Sprintf("%d files", len(next)), Detail: "first scan recorded as the baseline"})
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].Subject < evs[j].Subject })
	if err := s.Store.AddSecurityEvents(evs); err != nil {
		return nil
	}
	if err := s.Store.ReplaceFIMState(node, next); err != nil {
		return nil
	}
	var notify []store.SecurityEvent
	for _, e := range evs {
		if e.Kind != "fim.baseline" {
			notify = append(notify, e)
		}
	}
	if len(notify) == 0 {
		return evs
	}
	sev := "warning"
	for _, e := range notify {
		if isCriticalFIM(e.Subject) {
			sev = "critical"
		}
	}
	title := fmt.Sprintf("Security: %s changed on %s", notify[0].Subject, host)
	var lines []string
	for i, e := range notify {
		if i == maxFIMNotify {
			lines = append(lines, fmt.Sprintf("…and %d more", len(notify)-maxFIMNotify))
			break
		}
		lines = append(lines, fmt.Sprintf("%s %s: %s", strings.TrimPrefix(e.Kind, "fim."), e.Subject, e.Detail))
	}
	if len(notify) > 1 {
		title = fmt.Sprintf("Security: %d watched files changed on %s", len(notify), host)
	}
	s.audit("system", "security.fim", node, "success", clip(strings.Join(lines, "; "), 400), "")
	s.raise(signal{Key: fmt.Sprintf("security.fim:%s:%d", node, now), Open: true, Point: true, Title: title,
		Message: strings.Join(lines, "\n"), Severity: sev, Nodes: []string{node}})
	return evs
}

func (s *Server) collectLogins(ctx context.Context, node, host string) {
	key := "sec_cursor:" + node
	cursor := s.Store.Setting(key, "")
	for page := 0; page < 5; page++ {
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		_, raw, err := s.nodeOp(cctx, node, "controller", "sec.logins", map[string]string{"cursor": cursor}, time.Minute)
		cancel()
		if err != nil {
			return
		}
		var b ops.LoginBatch
		if json.Unmarshal(raw, &b) != nil {
			return
		}
		s.applyLogins(node, host, b.Events, cursor == "")
		if b.Cursor != "" && b.Cursor != cursor && len(b.Cursor) <= 512 {
			cursor = b.Cursor
			s.Store.SetSetting(key, cursor)
		}
		if !b.More {
			return
		}
	}
}

// applyLogins records login events. backfill suppresses notifications.
func (s *Server) applyLogins(node, host string, events []ops.LoginEvent, backfill bool) {
	now := s.now()
	var evs []store.SecurityEvent
	var fresh []ops.LoginEvent
	for _, e := range events {
		if len(e.User) > 64 || len(e.From) > 64 || e.TS > now.Unix()+300 {
			continue
		}
		detail := "from " + e.From
		if e.Method != "" {
			detail += " (" + e.Method + ")"
		}
		evs = append(evs, store.SecurityEvent{NodeID: node, TS: e.TS, Kind: "ssh." + e.Result, Subject: e.User, Detail: detail})
		if e.Result == "accepted" {
			if isNew, err := s.Store.NoteSSHSource(node, e.User, e.From, e.TS); err == nil && isNew && !backfill {
				fresh = append(fresh, e)
			}
		}
	}
	if err := s.Store.AddSecurityEvents(evs); err != nil {
		return
	}
	for _, e := range fresh {
		s.audit("system", "security.ssh_new_source", node, "success", e.User+" from "+e.From, "")
		s.raise(signal{Key: "security.ssh:" + node + ":" + e.User + ":" + e.From, Open: true, Point: true, Severity: "warning", Nodes: []string{node},
			Title:   fmt.Sprintf("Security: first SSH login for %s from %s on %s", e.User, e.From, host),
			Message: fmt.Sprintf("%s logged in with %s at %s. This user has not logged in from this address before.", e.User, e.Method, time.Unix(e.TS, 0).UTC().Format(time.RFC3339))})
	}
	if backfill {
		return
	}
	fails, err := s.Store.CountSecurityEvents(node, "ssh.", now.Add(-bruteWindow).Unix())
	if err != nil {
		return
	}
	accepted, _ := s.Store.CountSecurityEvents(node, "ssh.accepted", now.Add(-bruteWindow).Unix())
	fails -= accepted
	st := &s.sec
	st.mu.Lock()
	if st.brute == nil {
		st.brute = map[string]time.Time{}
	}
	recent := now.Sub(st.brute[node]) < time.Hour
	if fails >= bruteThreshold && !recent {
		st.brute[node] = now
	}
	st.mu.Unlock()
	if fails >= bruteThreshold && !recent {
		s.raise(signal{Key: fmt.Sprintf("security.ssh_brute:%s:%d", node, now.Unix()), Open: true, Point: true, Severity: "warning", Nodes: []string{node},
			Title:   fmt.Sprintf("Security: %d failed SSH logins on %s in 10 minutes", fails, host),
			Message: "Repeated failed or invalid-user SSH logins. Consider key-only authentication and a rate limiter such as fail2ban."})
	}
}

func (s *Server) handleSecurityEvents(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	nodes, err := s.Store.ListNodes()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	want := r.URL.Query().Get("node")
	ids := []string{}
	for _, n := range nodes {
		if (want == "" || want == n.ID) && s.can(rc.user, n.ID, "monitor") {
			ids = append(ids, n.ID)
		}
	}
	kind := r.URL.Query().Get("kind")
	if kind != "" && kind != "fim." && kind != "ssh." {
		writeErr(w, 400, "kind must be fim. or ssh.")
		return
	}
	evs, err := s.Store.SecurityEvents(ids, kind, 500)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, evs)
}
