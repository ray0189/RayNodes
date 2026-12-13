package cloudflare

import (
	"encoding/json"
	"strings"
	"testing"
)

const existing = `{"ingress":[
 {"hostname":"app.example.com","service":"http://localhost:3000","originRequest":{"noTLSVerify":true}},
 {"hostname":"*.example.com","service":"http://localhost:9000"},
 {"service":"http_status:404"}],
 "warp-routing":{"enabled":true}}`

var ours = []Route{{"mgmt.example.com", "http://localhost:8443"}, {"nodes.example.com", "http://localhost:8443"}}

func TestAddRoutesPreservesEverything(t *testing.T) {
	out, added, err := AddRoutes(json.RawMessage(existing), ours)
	if err != nil || len(added) != 2 {
		t.Fatal(err, added)
	}
	var cfg struct {
		Ingress []map[string]any `json:"ingress"`
		Warp    map[string]any   `json:"warp-routing"`
	}
	json.Unmarshal(out, &cfg)
	if len(cfg.Ingress) != 5 || cfg.Ingress[0]["hostname"] != "mgmt.example.com" || cfg.Ingress[1]["hostname"] != "nodes.example.com" {
		t.Fatalf("our rules must be first: %v", cfg.Ingress)
	}
	if cfg.Ingress[2]["hostname"] != "app.example.com" || cfg.Ingress[2]["originRequest"].(map[string]any)["noTLSVerify"] != true {
		t.Fatal("existing rule or its options changed")
	}
	if cfg.Ingress[4]["service"] != "http_status:404" || cfg.Warp["enabled"] != true {
		t.Fatal("catch-all or other top-level settings lost")
	}
	// Idempotent: applying again adds nothing.
	if _, again, err := AddRoutes(out, ours); err != nil || len(again) != 0 {
		t.Fatal("second apply should be a no-op", err, again)
	}
}

func TestAddRoutesRefusesConflicts(t *testing.T) {
	cfg := `{"ingress":[{"hostname":"mgmt.example.com","service":"http://localhost:1"},{"service":"http_status:404"}]}`
	if _, _, err := AddRoutes(json.RawMessage(cfg), ours); err == nil || !strings.Contains(err.Error(), "will not change") {
		t.Fatalf("expected refusal, got %v", err)
	}
}

func TestInspectReportsWildcardShadow(t *testing.T) {
	st, _ := Inspect(json.RawMessage(existing), ours)
	if st[0].State != "missing" || st[0].Shadow != "*.example.com" {
		t.Fatalf("%+v", st[0])
	}
}

func TestEmptyConfigGetsCatchAll(t *testing.T) {
	out, _, err := AddRoutes(nil, ours)
	if err != nil || !strings.Contains(string(out), "http_status:404") {
		t.Fatal(err, string(out))
	}
}

func TestRemoveRoutesOnlyRemovesExactMatches(t *testing.T) {
	out, _, _ := AddRoutes(json.RawMessage(existing), ours)
	// a user-modified copy of our rule (extra option) must survive removal
	var m map[string]json.RawMessage
	json.Unmarshal(out, &m)
	back, n, err := RemoveRoutes(out, ours)
	if err != nil || n != 2 {
		t.Fatal(err, n)
	}
	if !strings.Contains(string(back), "app.example.com") || strings.Contains(string(back), "mgmt.example.com") {
		t.Fatal(string(back))
	}
	modified := `{"ingress":[{"hostname":"mgmt.example.com","service":"http://localhost:8443","originRequest":{"x":1}},{"service":"http_status:404"}]}`
	if _, n, _ := RemoveRoutes(json.RawMessage(modified), ours); n != 0 {
		t.Fatal("must not remove a rule the user changed")
	}
}
