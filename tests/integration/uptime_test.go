package integration

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/raynodes/raynodes/controller/server"
	"github.com/raynodes/raynodes/probe"
)

func TestUptimeMonitors(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			w.WriteHeader(503)
			return
		}
		w.Write([]byte("hello status-ok"))
	}))
	defer site.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	e := newEnv(t)
	server.ControllerProbeGuard = func(net.IP) error { return nil }
	t.Cleanup(func() { server.ControllerProbeGuard = probe.ControllerGuard })
	type res struct {
		Up     bool
		Detail string
	}
	cases := []struct {
		m  map[string]any
		up bool
		in string
	}{
		{map[string]any{"name": "a", "kind": "http", "target": site.URL}, true, "HTTP 200"},
		{map[string]any{"name": "a", "kind": "http", "target": site.URL + "/down"}, false, "HTTP 503"},
		{map[string]any{"name": "a", "kind": "keyword", "target": site.URL, "keyword": "status-ok"}, true, ""},
		{map[string]any{"name": "a", "kind": "keyword", "target": site.URL, "keyword": "absent"}, false, "keyword not found"},
		{map[string]any{"name": "a", "kind": "http", "target": site.URL + "/down", "expect_status": 503}, true, ""},
		{map[string]any{"name": "a", "kind": "tcp", "target": strings.TrimPrefix(site.URL, "http://")}, true, ""},
		{map[string]any{"name": "a", "kind": "tcp", "target": closed}, false, ""},
	}
	for i, c := range cases {
		var rs []res
		code := e.call("POST", "/api/monitors/test", c.m, &rs)
		if code != 200 || len(rs) != 1 || rs[0].Up != c.up || !strings.Contains(rs[0].Detail, c.in) {
			t.Errorf("case %d: code %d %+v", i, code, rs)
		}
	}
	for _, bad := range []map[string]any{
		{"name": "x", "kind": "http", "target": "file:///etc/passwd"},
		{"name": "x", "kind": "http", "target": "https://u:p@example.com"},
		{"name": "x", "kind": "tcp", "target": "example.com"},
		{"name": "x", "kind": "http", "target": "https://example.com", "interval_sec": 5},
	} {
		if code := e.call("POST", "/api/monitors", bad, nil); code != 400 {
			t.Errorf("accepted %v: %d", bad, code)
		}
	}
	if code := e.call("POST", "/api/monitors", map[string]any{"name": "Site", "kind": "http", "target": site.URL, "enabled": true}, nil); code != 200 {
		t.Fatalf("save %d", code)
	}
	var list []map[string]any
	e.call("GET", "/api/monitors", nil, &list)
	if len(list) != 1 || list[0]["name"] != "Site" || list[0]["interval_sec"].(float64) != 60 {
		t.Fatalf("%v", list)
	}
}
