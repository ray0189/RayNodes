package integration

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

// TestMultiLocationProbes: a monitor runs from the controller and from two
// nodes; each node is limited by its own probe_allow policy, and the
// controller refuses loopback targets for its own checks.
func TestMultiLocationProbes(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	allowed, _ := e.node(ctx, "probe-allowed", ops.Policy{ProbeAllow: []string{"127.0.0.0/8"}})
	denied, _ := e.node(ctx, "probe-denied", ops.Policy{ProbeAllow: []string{"10.0.0.0/8"}})
	off, _ := e.node(ctx, "probe-off", ops.Policy{})
	go e.srv.RunUptime(ctx)

	mon := map[string]any{"name": "svc", "kind": "tcp", "target": ln.Addr().String(), "interval_sec": 60, "timeout_sec": 5, "enabled": true, "sources": []string{allowed, denied, off}}
	var res []map[string]any
	if c := e.call("POST", "/api/monitors/test", mon, &res); c != 200 || len(res) != 4 {
		t.Fatalf("test: %d %v", c, res)
	}
	by := map[string]map[string]any{}
	for _, r := range res {
		s, _ := r["source"].(string)
		by[s] = r
	}
	if by[""]["up"] == true || !strings.Contains(by[""]["detail"].(string), "loopback") {
		t.Fatalf("controller probed loopback: %v", by[""])
	}
	if by[allowed]["up"] != true {
		t.Fatalf("allowed node: %v", by[allowed])
	}
	if by[denied]["up"] == true || !strings.Contains(by[denied]["detail"].(string), "allowed probe ranges") {
		t.Fatalf("denied node probed: %v", by[denied])
	}
	if by[off]["up"] == true || !strings.Contains(strings.ToLower(by[off]["detail"].(string)), "polic") {
		t.Fatalf("probe-off node probed: %v", by[off])
	}

	// Saved monitor runs on schedule; locations are reported separately.
	var saved map[string]any
	if c := e.call("POST", "/api/monitors", mon, &saved); c != 200 {
		t.Fatalf("save: %d %v", c, saved)
	}
	waitFor(t, 30*time.Second, "location results", func() bool {
		var ms []struct {
			Locations []struct {
				Source string          `json:"source"`
				Last   *map[string]any `json:"last"`
			} `json:"locations"`
		}
		e.call("GET", "/api/monitors", nil, &ms)
		if len(ms) != 1 {
			return false
		}
		n := 0
		for _, l := range ms[0].Locations {
			if l.Last != nil {
				n++
			}
		}
		return n == 4
	})

	// The generic op API: a viewer cannot run probes; unknown hosts outside
	// policy are refused by the node, and tracepath args cannot inject options.
	r := e.op(allowed, "net.trace", map[string]any{"target": "-f"}, "")
	if r.code == 200 {
		t.Fatalf("option injection: %s", r.raw)
	}
	r = e.op(denied, "net.trace", map[string]any{"target": "127.0.0.1"}, "")
	if r.code == 200 || !strings.Contains(string(r.raw), "allowed probe ranges") {
		t.Fatalf("trace outside policy: %d %s", r.code, r.raw)
	}
}
