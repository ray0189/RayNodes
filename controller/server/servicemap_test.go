package server

import (
	"testing"

	"github.com/raynodes/raynodes/agent/ops"
)

func TestBuildServiceMap(t *testing.T) {
	nodes := []smNode{{ID: "app", Hostname: "app-1", IPs: []string{"10.0.0.5"}}, {ID: "db", Hostname: "db-1", IPs: []string{"10.0.0.6"}}}
	snaps := map[string]*ops.ConnSnapshot{
		"app": {Edges: []ops.ConnEdge{
			{Dir: "out", Process: "node", RemoteIP: "10.0.0.6", RemotePort: 5432, Count: 4},
			{Dir: "out", Process: "node", RemoteIP: "151.101.1.1", RemotePort: 443, Count: 1},
			{Dir: "in", Process: "nginx", LocalPort: 443, RemoteIP: "203.0.113.9", Count: 2},
			{Dir: "out", Process: "node", RemoteIP: "127.0.0.1", RemotePort: 6379, Count: 1},
			{Dir: "in", Process: "redis-server", LocalPort: 6379, RemoteIP: "127.0.0.1", Count: 1},
		}},
		"db": {Edges: []ops.ConnEdge{{Dir: "in", Process: "postgres", LocalPort: 5432, RemoteIP: "10.0.0.5", Count: 4}}},
	}
	edges := buildServiceMap(nodes, snaps)
	find := func(f func(smEdge) bool) *smEdge {
		for i := range edges {
			if f(edges[i]) {
				return &edges[i]
			}
		}
		return nil
	}
	if e := find(func(e smEdge) bool { return e.From.Node == "app" && e.To.Node == "db" }); e == nil || e.To.Process != "postgres" || e.Count != 4 || e.From.Process != "node" || e.To.Port != 5432 {
		t.Fatalf("app→db: %+v", edges)
	}
	if e := find(func(e smEdge) bool { return e.To.IP == "151.101.1.1" }); e == nil || e.To.Node != "" {
		t.Fatalf("external: %+v", edges)
	}
	if e := find(func(e smEdge) bool { return e.From.IP == "203.0.113.9" }); e == nil || e.To.Process != "nginx" {
		t.Fatalf("external client: %+v", edges)
	}
	if e := find(func(e smEdge) bool { return e.From.Node == "app" && e.To.Node == "app" }); e == nil || e.To.Process != "redis-server" {
		t.Fatalf("local: %+v", edges)
	}
	// The db's inbound edge from app is not double counted.
	n := 0
	for _, e := range edges {
		if e.To.Node == "db" {
			n++
		}
	}
	if n != 1 || len(edges) != 4 {
		t.Fatalf("edges: %+v", edges)
	}
}
