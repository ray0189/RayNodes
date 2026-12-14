package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/collect"
	"github.com/raynodes/raynodes/controller/store"
)

func TestPrometheusExport(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	get := func(auth string) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/metrics/prometheus", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if c, _ := get(""); c != 401 {
		t.Fatalf("export open without a token: %d", c)
	}
	tok := scrapePrefix + "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	s.Store.SetSetting(settingScrape, scrapeHash(tok))
	for _, bad := range []string{"Bearer " + tok + "x", "Basic " + tok, "Bearer rn_scrape_", tok} {
		if c, _ := get(bad); c != 401 {
			t.Fatalf("accepted %q: %d", bad, c)
		}
	}
	s.Store.CreateNode(&store.Node{ID: "n1", Hostname: `we"b`, PublicKey: []byte("k"), CreatedAt: time.Now()})
	s.Store.CreateNode(&store.Node{ID: "n2", Hostname: "db", PublicKey: []byte("k2"), CreatedAt: time.Now()})
	ac := &agentConn{nodeID: "n1"}
	ac.sample = &collect.Sample{CPU: &collect.CPU{Total: 12.5}, Mounts: []collect.Mount{{Path: "/var/lib", Used: 50, Total: 100}}}
	s.hub.m["n1"] = ac
	s.lookupLim.Reset("scrape:192.0.2.1")
	c, body := get("Bearer " + tok)
	if c != 200 {
		t.Fatalf("scrape: %d %s", c, body)
	}
	for _, want := range []string{
		`raynodes_node_up{node="n1",hostname="we\"b"} 1`,
		`raynodes_node_up{node="n2",hostname="db"} 0`,
		`raynodes_cpu{node="n1",hostname="we\"b"} 12.5`,
		`raynodes_fs_pct{node="n1",hostname="we\"b",mount="/var/lib"} 50`,
		"# TYPE raynodes_cpu gauge",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in\n%s", want, body)
		}
	}
	// Repeated bad tokens are rate limited.
	for i := 0; i < 12; i++ {
		get("Bearer rn_scrape_wrong")
	}
	if c, _ := get("Bearer " + tok); c != 429 {
		t.Fatalf("no rate limit after failures: %d", c)
	}
}
