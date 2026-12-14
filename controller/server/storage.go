package server

// Storage health (module "storage"): every 5 minutes each online device
// reports its RAID arrays, ZFS pools and LVM volumes (read-only). An item
// that turns degraded, rebuilding, failed or (thin pool) nearly full
// raises an alert, which resolves when it is healthy again. State is kept
// in memory: after a controller restart, open problems alert once more.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/protocol"
)

const storageEvery = 5 * time.Minute

type storageState struct {
	mu   sync.Mutex
	last map[string]storageReport // by node
	open map[string]bool          // alert keys currently open
}

type storageReport struct {
	NodeID string            `json:"node_id"`
	At     int64             `json:"at"`
	Items  []ops.StorageItem `json:"items"`
	Error  string            `json:"error,omitempty"`
}

func (s *Server) RunStorage(ctx context.Context) {
	t := time.NewTicker(storageEvery)
	defer t.Stop()
	for {
		if s.modOn("storage") {
			s.storageOnce(ctx, "")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) storageOnce(ctx context.Context, only string) {
	nodes, _ := s.Store.ListNodes()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, n := range nodes {
		if n.Status != "active" || s.hub.get(n.ID) == nil || (only != "" && n.ID != only) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			s.collectStorage(ctx, id)
		}(n.ID)
	}
	wg.Wait()
}

func (s *Server) collectStorage(ctx context.Context, node string) {
	rep := storageReport{NodeID: node, At: s.now().Unix(), Items: []ops.StorageItem{}}
	_, raw, err := s.nodeOp(ctx, node, "controller:storage", "storage.status", nil, time.Minute)
	if err == nil {
		var items []ops.StorageItem
		if json.Unmarshal(raw, &items) != nil || len(items) > 2000 {
			err = fmt.Errorf("invalid storage report")
		} else {
			rep.Items = items
		}
	}
	if err != nil {
		rep.Error = clip(err.Error(), 200)
	}
	st := &s.storage
	st.mu.Lock()
	if st.last == nil {
		st.last, st.open = map[string]storageReport{}, map[string]bool{}
	}
	st.last[node] = rep
	if err != nil { // keep alert state unchanged when the device can't answer
		st.mu.Unlock()
		return
	}
	seen := map[string]bool{}
	type change struct {
		sig signal
	}
	var changes []change
	for _, it := range rep.Items {
		key := fmt.Sprintf("storage:%s:%s:%s", node, it.Kind, clip(it.Name, 100))
		seen[key] = true
		bad := it.Health != "ok"
		if bad && !st.open[key] {
			sev := "warning"
			if it.Health == "failed" || it.Health == "degraded" {
				sev = "critical"
			}
			st.open[key] = true
			changes = append(changes, change{signal{Key: key, Open: true, Severity: sev, Nodes: []string{node},
				Title:   fmt.Sprintf("%s %s on %s is %s", kindName(it.Kind), clip(it.Name, 100), s.hostname(node), it.Health),
				Message: clip(it.Detail, 500)}})
		} else if !bad && st.open[key] {
			delete(st.open, key)
			changes = append(changes, change{signal{Key: key, Open: false, Nodes: []string{node}, Title: fmt.Sprintf("%s %s on %s is healthy again", kindName(it.Kind), clip(it.Name, 100), s.hostname(node))}})
		}
	}
	// Items that disappeared (array stopped and removed, pool exported):
	// resolve their alerts.
	prefix := "storage:" + node + ":"
	for key := range st.open {
		if len(key) > len(prefix) && key[:len(prefix)] == prefix && !seen[key] {
			delete(st.open, key)
			changes = append(changes, change{signal{Key: key, Open: false, Nodes: []string{node}, Title: "Storage item no longer present on " + s.hostname(node)}})
		}
	}
	st.mu.Unlock()
	for _, c := range changes {
		s.raise(c.sig)
	}
}

func kindName(k string) string {
	switch k {
	case "md":
		return "RAID array"
	case "zpool":
		return "ZFS pool"
	case "vg":
		return "Volume group"
	case "lv":
		return "Logical volume"
	}
	return k
}

func (s *Server) handleStorage(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if node := r.URL.Query().Get("refresh"); node != "" {
		if !s.can(rc.user, node, protocol.CapMonitor) {
			writeErr(w, 403, "insufficient permissions for this node")
			return
		}
		s.collectStorage(r.Context(), node)
	}
	st := &s.storage
	st.mu.Lock()
	out := []storageReport{}
	for id, rep := range st.last {
		if s.can(rc.user, id, protocol.CapMonitor) {
			out = append(out, rep)
		}
	}
	st.mu.Unlock()
	writeJSON(w, 200, out)
}
