package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/raynodes/raynodes/controller/server"
)

const cfToken = "test_cloudflare_token_abcdefghijklmnop"
const tunID = "11111111-2222-3333-4444-555555555555"

// fakeCF imitates the Cloudflare endpoints RayNodes uses.
type fakeCF struct {
	mu      sync.Mutex
	config  json.RawMessage
	records []map[string]any
	puts    int
	failDNS bool
}

func (f *fakeCF) serve(t *testing.T) *httptest.Server {
	ok := func(w http.ResponseWriter, v any) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": v})
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+cfToken {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 1000, "message": "Invalid API Token"}}})
			return
		}
		p := r.URL.Path
		switch {
		case p == "/user/tokens/verify":
			ok(w, map[string]string{"status": "active"})
		case p == "/accounts":
			ok(w, []map[string]string{{"id": "acct1", "name": "Home"}})
		case strings.HasSuffix(p, "/cfd_tunnel") && r.Method == "GET":
			ok(w, []map[string]any{{"id": tunID, "name": "home", "status": "healthy", "remote_config": true},
				{"id": "99999999-2222-3333-4444-555555555555", "name": "legacy", "status": "healthy", "remote_config": false}})
		case strings.HasSuffix(p, "/configurations") && r.Method == "GET":
			ok(w, map[string]any{"config": f.config})
		case strings.HasSuffix(p, "/configurations") && r.Method == "PUT":
			var b struct{ Config json.RawMessage }
			json.NewDecoder(r.Body).Decode(&b)
			f.config = b.Config
			f.puts++
			ok(w, nil)
		case p == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				ok(w, []map[string]string{{"id": "zone1", "name": "example.com"}})
			} else {
				ok(w, []any{})
			}
		case p == "/zones/zone1/dns_records" && r.Method == "GET":
			out := []map[string]any{}
			for _, rec := range f.records {
				if rec["name"] == r.URL.Query().Get("name") {
					out = append(out, rec)
				}
			}
			ok(w, out)
		case p == "/zones/zone1/dns_records" && r.Method == "POST":
			if f.failDNS {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 81057, "message": "simulated failure"}}})
				return
			}
			var rec map[string]any
			json.NewDecoder(r.Body).Decode(&rec)
			rec["id"] = "rec" + string(rune('a'+len(f.records)))
			f.records = append(f.records, rec)
			ok(w, rec)
		case strings.HasPrefix(p, "/zones/zone1/dns_records/") && r.Method == "DELETE":
			id := strings.TrimPrefix(p, "/zones/zone1/dns_records/")
			for i, rec := range f.records {
				if rec["id"] == id {
					f.records = append(f.records[:i], f.records[i+1:]...)
					break
				}
			}
			ok(w, map[string]string{"id": id})
		default:
			t.Errorf("unexpected Cloudflare call %s %s", r.Method, p)
			w.WriteHeader(404)
		}
	}))
}

func cfEnv(t *testing.T, f *fakeCF) *env {
	ts := f.serve(t)
	t.Cleanup(ts.Close)
	server.SetCloudflareBaseForTest(ts.URL)
	t.Cleanup(func() { server.SetCloudflareBaseForTest("https://api.cloudflare.com/client/v4") })
	return newEnvCfg(t, func(c *server.Config) {
		c.AgentURL = "https://nodes.example.com"
		c.PublicOrigin = "https://mgmt.example.com"
	})
}

func TestCloudflarePublishAddOnlyAndRemove(t *testing.T) {
	f := &fakeCF{config: json.RawMessage(`{"ingress":[{"hostname":"app.example.com","service":"http://localhost:3000"},{"service":"http_status:404"}]}`),
		records: []map[string]any{{"id": "user1", "type": "A", "name": "app.example.com", "content": "1.2.3.4"}}}
	e := cfEnvWithOrigin(t, f)

	if code := e.call("POST", "/api/cloudflare/token", map[string]string{"token": cfToken}, nil); code == 200 {
		t.Fatal("connecting Cloudflare must require re-authentication")
	}
	if code := e.call("POST", "/api/cloudflare/token", map[string]string{"token": "wrong_token_wrong_token_xx", "password": adminPW}, nil); code != 400 {
		t.Fatalf("bad token accepted: %d", code)
	}
	if code := e.call("POST", "/api/cloudflare/token", map[string]string{"token": cfToken, "password": adminPW}, nil); code != 200 {
		t.Fatalf("connect: %d", code)
	}
	// Token is sealed at rest, never stored in plain text.
	if v := e.srv.Store.Setting("cf_token", ""); v == "" || strings.Contains(v, cfToken) {
		t.Fatal("token stored in plain text")
	}
	if fi, err := os.Stat(filepath.Join(e.dataDir, "secret.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("secret.key perms: %v", err)
	}

	var plan struct {
		CanApply bool `json:"can_apply"`
		Problems []string
	}
	e.call("POST", "/api/cloudflare/plan", map[string]string{"tunnel_id": tunID}, &plan)
	if !plan.CanApply {
		t.Fatalf("plan: %+v", plan)
	}
	// Locally-managed tunnels are never edited.
	e.call("POST", "/api/cloudflare/plan", map[string]string{"tunnel_id": "99999999-2222-3333-4444-555555555555"}, &plan)
	if plan.CanApply {
		t.Fatal("locally-managed tunnel must not be editable")
	}
	if code := e.call("POST", "/api/cloudflare/apply", map[string]string{"tunnel_id": tunID, "password": adminPW}, nil); code != 200 {
		t.Fatalf("apply: %d", code)
	}
	cfg := string(f.config)
	if !strings.Contains(cfg, "mgmt.example.com") || !strings.Contains(cfg, "nodes.example.com") || !strings.Contains(cfg, "app.example.com") || !strings.Contains(cfg, "http_status:404") {
		t.Fatalf("config after apply: %s", cfg)
	}
	if len(f.records) != 3 {
		t.Fatalf("expected 2 new DNS records plus the user's: %v", f.records)
	}
	// Re-applying is a no-op.
	puts := f.puts
	e.call("POST", "/api/cloudflare/apply", map[string]string{"tunnel_id": tunID, "password": adminPW}, nil)
	if f.puts != puts || len(f.records) != 3 {
		t.Fatal("second apply changed something")
	}
	// Remove takes away only what RayNodes added.
	if code := e.call("POST", "/api/cloudflare/remove", map[string]string{"password": adminPW}, nil); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if len(f.records) != 1 || f.records[0]["id"] != "user1" {
		t.Fatalf("user's DNS record touched: %v", f.records)
	}
	if strings.Contains(string(f.config), "mgmt.example.com") || !strings.Contains(string(f.config), "app.example.com") {
		t.Fatalf("config after remove: %s", f.config)
	}
}

func TestCloudflareRefusesConflictsAndRollsBack(t *testing.T) {
	f := &fakeCF{config: json.RawMessage(`{"ingress":[{"service":"http_status:404"}]}`),
		records: []map[string]any{{"id": "user1", "type": "A", "name": "nodes.example.com", "content": "1.2.3.4"}}}
	e := cfEnvWithOrigin(t, f)
	e.call("POST", "/api/cloudflare/token", map[string]string{"token": cfToken, "password": adminPW}, nil)
	if code := e.call("POST", "/api/cloudflare/apply", map[string]string{"tunnel_id": tunID, "password": adminPW}, nil); code != 409 {
		t.Fatalf("existing DNS record must block: %d", code)
	}
	if f.puts != 0 {
		t.Fatal("tunnel changed despite conflict")
	}
	// DNS failure mid-way rolls back the ingress change.
	f.records = nil
	f.failDNS = true
	if code := e.call("POST", "/api/cloudflare/apply", map[string]string{"tunnel_id": tunID, "password": adminPW}, nil); code != 409 {
		t.Fatalf("expected failure: %d", code)
	}
	if strings.Contains(string(f.config), "mgmt.example.com") {
		t.Fatalf("ingress not rolled back: %s", f.config)
	}
}

func cfEnvWithOrigin(t *testing.T, f *fakeCF) *env { return cfEnv(t, f) }

func TestLoopbackOriginOnlyForLoopbackHost(t *testing.T) {
	e := newEnv(t)
	// The test server listens on 127.0.0.1:PORT, so a page served from that
	// exact loopback origin is accepted; any other origin is not.
	host := strings.TrimPrefix(e.ts.URL, "http://")
	e.origin = "http://" + host
	if code := e.call("POST", "/api/me/sessions/revoke-others", map[string]string{}, nil); code != 200 {
		t.Fatalf("exact loopback origin should be accepted: %d", code)
	}
	e.origin = "http://localhost:1"
	if code := e.call("POST", "/api/me/sessions/revoke-others", map[string]string{}, nil); code != 403 {
		t.Fatalf("mismatched loopback origin accepted: %d", code)
	}
}
