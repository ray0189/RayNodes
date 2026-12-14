package server

// Virtual machines (module "virt", read-only): libvirt domains on every
// online device the user may monitor.

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/protocol"
)

type vmNode struct {
	NodeID    string   `json:"node_id"`
	Installed bool     `json:"installed"`
	VMs       []ops.VM `json:"vms"`
	Error     string   `json:"error,omitempty"`
}

func (s *Server) handleVMs(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	nodes, _ := s.Store.ListNodes()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	res := []vmNode{}
	for _, n := range nodes {
		if n.Status != "active" || s.hub.get(n.ID) == nil || !s.can(rc.user, n.ID, protocol.CapMonitor) {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			out := vmNode{NodeID: id, VMs: []ops.VM{}}
			_, raw, err := s.nodeOp(ctx, id, rc.user.Username, "vm.list", nil, 40*time.Second)
			if err != nil {
				out.Error = clip(err.Error(), 300)
			} else {
				var v struct {
					Installed bool     `json:"installed"`
					VMs       []ops.VM `json:"vms"`
				}
				if json.Unmarshal(raw, &v) != nil || len(v.VMs) > 500 {
					out.Error = "invalid report"
				} else if v.Installed {
					out.Installed, out.VMs = true, v.VMs
				}
			}
			mu.Lock()
			if out.Installed || out.Error != "" {
				res = append(res, out)
			}
			mu.Unlock()
		}(n.ID)
	}
	wg.Wait()
	writeJSON(w, 200, res)
}
