package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/raynodes/raynodes/protocol"
)

func TestModuleDefsCoverRealOps(t *testing.T) {
	for _, m := range moduleDefs {
		for _, p := range m.OpPrefixes {
			found := false
			for op := range protocol.Ops {
				if op == p || (strings.HasSuffix(p, ".") && strings.HasPrefix(op, p)) {
					found = true
				}
			}
			if !found {
				t.Errorf("module %s names no real op with %q", m.ID, p)
			}
		}
	}
	for op, want := range map[string]string{"docker.ps": "docker", "files.read": "files", "terminal": "terminal", "exec.run": "terminal", "sys.info": "", "sec.fim": "security", "fwd.dial": "forwarding"} {
		if got := moduleOfOp(op); got != want {
			t.Errorf("%s → %q, want %q", op, got, want)
		}
	}
	for p, want := range map[string]string{"/api/monitors": "uptime", "/api/monitors/test": "uptime", "/api/monitorsx": "", "/api/nodes/n1/download": "files", "/api/nodes/n1/metrics": "", "/api/push/abc": "uptime", "/api/metrics/prometheus": "prometheus", "/api/me": ""} {
		if got := moduleOfPath(p); got != want {
			t.Errorf("%s → %q, want %q", p, got, want)
		}
	}
}

func TestDisabledModuleGates(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	get := func(p string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		return w.Code
	}
	if c := get("/api/metrics/prometheus"); c != 401 {
		t.Fatalf("enabled by default: %d", c)
	}
	if err := s.setDisabledModules([]string{"prometheus", "docker", "bogus"}); err != nil {
		t.Fatal(err)
	}
	if c := get("/api/metrics/prometheus"); c != 404 {
		t.Fatalf("disabled module served: %d", c)
	}
	if c := get("/api/me"); c == 404 {
		t.Fatal("core route gated")
	}
	if _, _, err := s.nodeOp(context.Background(), "n1", "x", "docker.ps", nil, 0); err == nil || !strings.Contains(err.Error(), "docker module is disabled") {
		t.Fatalf("op not refused: %v", err)
	}
	if s.Store.Setting(settingModules, "") != "docker,prometheus" {
		t.Fatal("unknown module stored")
	}
	s.setDisabledModules(nil)
	if c := get("/api/metrics/prometheus"); c != 401 {
		t.Fatalf("re-enabled: %d", c)
	}
}
