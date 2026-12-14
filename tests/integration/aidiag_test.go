package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/server"
)

// A local stand-in for the Claude API records what the controller sends and
// answers with a fixed structured reply (one fabricated citation included).
func TestAIDiagnoseRedactsAndEnforcesCitations(t *testing.T) {
	// Settings in the controller's environment must not reach the request.
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-ambient-should-not-be-used")
	t.Setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Ambient: yes")
	var mu sync.Mutex
	var sent, apiKey string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = string(b)
		if r.Header.Get("X-Ambient") != "" {
			sent += " AMBIENT"
		}
		apiKey = r.Header.Get("X-Api-Key") + "|" + r.Header.Get("Authorization")
		mu.Unlock()
		answer := `{"summary":{"text":"web-1 is down","evidence":["E1"]},"likely_causes":[{"text":"real","evidence":["E1"]},{"text":"invented","evidence":["E99"]}],"proposed_actions":[{"text":"check the service logs","evidence":["E1"]}],"unknowns":["why"]}`
		out, _ := json.Marshal(map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "stop_reason": "end_turn",
			"content": []map[string]any{{"type": "text", "text": answer}}, "usage": map[string]int{"input_tokens": 1, "output_tokens": 1}})
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}))
	defer fake.Close()
	md := filepath.Join(t.TempDir(), "mdstat")
	os.WriteFile(md, []byte("Personalities : [raid1]\nmd0 : active raid1 sdb1[1](F) sda1[0]\n      1046528 blocks super 1.2 [2/1] [U_]\n\nunused devices: <none>\n"), 0o644)
	ops.MdstatPath = md
	defer func() { ops.MdstatPath = "/proc/mdstat" }()
	e := newEnvCfg(t, func(c *server.Config) { c.AIBaseURL = fake.URL })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := e.node(ctx, "web-1", ops.Policy{})
	e.call("GET", "/api/storage?refresh="+id, nil, nil)
	var incs []struct{ ID int64 }
	waitFor(t, 10*time.Second, "incident", func() bool { e.call("GET", "/api/incidents", nil, &incs); return len(incs) > 0 })
	path := "/api/incidents/" + itoa(int(incs[0].ID)) + "/diagnose"
	if c := e.call("POST", path, nil, nil); c != 404 {
		t.Fatalf("module off: %d", c)
	}
	e.enableModules("ai")
	if c := e.call("POST", path, nil, nil); c != 409 {
		t.Fatalf("no key: %d", c)
	}
	if c := e.call("POST", "/api/ai/config", map[string]any{"api_key": "sk-ant-test-key-0123456789"}, nil); c != 401 {
		t.Fatalf("config without reauth: %d", c)
	}
	if c := e.call("POST", "/api/ai/config", map[string]any{"api_key": "sk-ant-test-key-0123456789", "password": adminPW}, nil); c != 200 {
		t.Fatalf("config: %d", c)
	}
	var cfg map[string]any
	e.call("GET", "/api/ai/config", nil, &cfg)
	if b, _ := json.Marshal(cfg); strings.Contains(string(b), "sk-ant-test") {
		t.Fatal("key returned")
	}
	var res struct {
		Result struct {
			Summary   struct{ Text string }
			Causes    []struct{ Text string } `json:"likely_causes"`
			Dropped   int                     `json:"dropped_uncited"`
			Proposals []struct{ Text string } `json:"proposed_actions"`
		}
		Evidence []struct{ ID, Text string }
	}
	if c := e.call("POST", path, nil, &res); c != 200 {
		t.Fatalf("diagnose: %d", c)
	}
	mu.Lock()
	defer mu.Unlock()
	if apiKey != "|Bearer sk-ant-test-key-0123456789" && apiKey != "sk-ant-test-key-0123456789|" {
		t.Fatalf("key not sent: %q", apiKey)
	}
	if strings.Contains(sent, "AMBIENT") || !strings.Contains(sent, "md0") || !strings.Contains(sent, "web-1") || strings.Contains(sent, `"tools"`) {
		t.Fatalf("request: %s", sent)
	}
	if res.Result.Summary.Text != "web-1 is down" || len(res.Result.Causes) != 1 || res.Result.Dropped != 1 || len(res.Result.Proposals) != 1 {
		t.Fatalf("%+v", res.Result)
	}
	raw, _ := os.ReadFile(filepath.Join(e.dataDir, "raynodes.db"))
	wal, _ := os.ReadFile(filepath.Join(e.dataDir, "raynodes.db-wal"))
	if strings.Contains(string(raw)+string(wal), "sk-ant-test-key-0123456789") {
		t.Fatal("API key stored in plain text")
	}
}
