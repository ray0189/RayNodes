package server

// WireGuard overview (module "wireguard", read-only): asks every online
// device the user may monitor for its interfaces and peers, and links
// devices whose interface key appears as another device's peer. Private
// and preshared keys never leave the device (see agent/ops/wireguard.go).

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/protocol"
)

// A peer with an endpoint whose last handshake is older than this is stale
// (WireGuard re-handshakes every 2 minutes while traffic flows).
const wgStale = 3 * time.Minute

type wgNode struct {
	NodeID     string            `json:"node_id"`
	Installed  bool              `json:"installed"`
	Interfaces []ops.WGInterface `json:"interfaces"`
	Error      string            `json:"error,omitempty"`
}

type wgLink struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Interface string `json:"interface"`
	State     string `json:"state"` // up | stale | never
}

func (s *Server) handleWireGuard(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	nodes, _ := s.Store.ListNodes()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	res := []wgNode{}
	for _, n := range nodes {
		if n.Status != "active" || s.hub.get(n.ID) == nil || !s.can(rc.user, n.ID, protocol.CapMonitor) {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			out := wgNode{NodeID: id, Interfaces: []ops.WGInterface{}}
			_, raw, err := s.nodeOp(ctx, id, rc.user.Username, "wg.status", nil, 20*time.Second)
			if err != nil {
				out.Error = clip(err.Error(), 300)
			} else {
				var v struct {
					Installed  bool              `json:"installed"`
					Interfaces []ops.WGInterface `json:"interfaces"`
				}
				if json.Unmarshal(raw, &v) != nil || len(v.Interfaces) > 64 {
					out.Error = "invalid report"
				} else {
					out.Installed, out.Interfaces = v.Installed, v.Interfaces
				}
			}
			mu.Lock()
			res = append(res, out)
			mu.Unlock()
		}(n.ID)
	}
	wg.Wait()
	writeJSON(w, 200, map[string]any{"nodes": res, "links": wgLinks(res, s.now())})
}

func wgLinks(nodes []wgNode, now time.Time) []wgLink {
	owner := map[string]string{} // interface public key -> node
	for _, n := range nodes {
		for _, i := range n.Interfaces {
			owner[i.PublicKey] = n.NodeID
		}
	}
	links := []wgLink{}
	for _, n := range nodes {
		for _, i := range n.Interfaces {
			for _, p := range i.Peers {
				to, ok := owner[p.PublicKey]
				if !ok || to == n.NodeID {
					continue
				}
				st := "up"
				if p.LastHandshake == 0 {
					st = "never"
				} else if now.Sub(time.Unix(p.LastHandshake, 0)) > wgStale {
					st = "stale"
				}
				links = append(links, wgLink{From: n.NodeID, To: to, Interface: i.Name, State: st})
			}
		}
	}
	return links
}
