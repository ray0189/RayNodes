package server

// Service map: asks each device the user may monitor for its established
// TCP connections (sys.connections) and joins them into edges between
// processes on known devices. Addresses that belong to no known device are
// grouped as external. Built on request; nothing is stored.

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

type smEnd struct {
	Node     string `json:"node,omitempty"` // empty = not a known device
	Hostname string `json:"hostname,omitempty"`
	Process  string `json:"process,omitempty"`
	IP       string `json:"ip,omitempty"`
	Port     int    `json:"port,omitempty"`
}

type smEdge struct {
	From  smEnd `json:"from"`
	To    smEnd `json:"to"`
	Count int   `json:"count"`
}

type smNode struct {
	ID       string   `json:"id"`
	Hostname string   `json:"hostname"`
	IPs      []string `json:"ips"`
	Error    string   `json:"error,omitempty"`
}

type serviceMap struct {
	Nodes []smNode `json:"nodes"`
	Edges []smEdge `json:"edges"`
	At    int64    `json:"at"`
}

const maxMapNodes = 100

func (s *Server) handleServiceMap(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	nodes, err := s.Store.ListNodes()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	snaps := map[string]*ops.ConnSnapshot{}
	var out serviceMap
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, n := range nodes {
		if n.Status != "active" || !s.can(rc.user, n.ID, "monitor") || s.hub.get(n.ID) == nil || len(out.Nodes) >= maxMapNodes {
			continue
		}
		sn := smNode{ID: n.ID, Hostname: n.Hostname}
		out.Nodes = append(out.Nodes, sn)
		idx := len(out.Nodes) - 1
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			_, raw, err := s.nodeOp(ctx, id, rc.user.Username, "sys.connections", nil, 15*time.Second)
			var snap ops.ConnSnapshot
			if err == nil {
				err = json.Unmarshal(raw, &snap)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Nodes[idx].Error = clip(err.Error(), 120)
				return
			}
			snaps[id] = &snap
			out.Nodes[idx].IPs = snap.LocalIPs
		}(n.ID)
	}
	wg.Wait()
	out.Edges = buildServiceMap(out.Nodes, snaps)
	out.At = s.now().Unix()
	writeJSON(w, 200, out)
}

// buildServiceMap is pure: it joins per-device snapshots into edges.
func buildServiceMap(nodes []smNode, snaps map[string]*ops.ConnSnapshot) []smEdge {
	ipOwner := map[string]string{}
	host := map[string]string{}
	for _, n := range nodes {
		host[n.ID] = n.Hostname
		for _, ip := range n.IPs {
			ipOwner[ip] = n.ID
		}
	}
	// process listening on (node, port), from inbound edges
	listener := map[string]string{}
	key := func(node string, port int) string { return node + "|" + itoa(port) }
	for id, sn := range snaps {
		for _, e := range sn.Edges {
			if e.Dir == "in" && e.Process != "" {
				listener[key(id, e.LocalPort)] = e.Process
			}
		}
	}
	type k struct {
		from, fproc, to, tproc, ip string
		port                       int
	}
	agg := map[k]int{}
	for id, sn := range snaps {
		for _, e := range sn.Edges {
			loop := e.RemoteIP == "127.0.0.1" || e.RemoteIP == "::1"
			remote := ipOwner[e.RemoteIP]
			if loop {
				remote = id
			}
			switch e.Dir {
			case "out":
				ip := ""
				if remote == "" {
					ip = e.RemoteIP
				}
				agg[k{id, e.Process, remote, listener[key(remote, e.RemotePort)], ip, e.RemotePort}] += e.Count
			case "in":
				if remote != "" && snaps[remote] != nil {
					continue // the client side reports this edge as outbound
				}
				// a client that is not a monitored device (or is offline)
				agg[k{remote, "", id, e.Process, map[bool]string{true: e.RemoteIP}[remote == ""], e.LocalPort}] += e.Count
			}
		}
	}
	var edges []smEdge
	for x, n := range agg {
		e := smEdge{Count: n}
		e.From = smEnd{Node: x.from, Hostname: host[x.from], Process: x.fproc}
		e.To = smEnd{Node: x.to, Hostname: host[x.to], Process: x.tproc, Port: x.port}
		if x.ip != "" {
			if x.from == "" {
				e.From.IP = x.ip
			} else {
				e.To.IP = x.ip
			}
		}
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Count != edges[j].Count {
			return edges[i].Count > edges[j].Count
		}
		a, _ := json.Marshal(edges[i])
		b, _ := json.Marshal(edges[j])
		return string(a) < string(b)
	})
	if len(edges) > 2000 {
		edges = edges[:2000]
	}
	return edges
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
