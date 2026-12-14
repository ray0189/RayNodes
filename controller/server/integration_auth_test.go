package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/raynodes/raynodes/controller/store"
)

func TestIntegrationCredentialsSealed(t *testing.T) {
	s := newTestServer(t)
	admin := &reqCtx{user: &store.User{Username: "root", Role: "admin"}}
	save := func(body string) (int, string) {
		w := httptest.NewRecorder()
		s.handleMonitorSave(w, httptest.NewRequest("POST", "/api/monitors", strings.NewReader(body)), admin)
		return w.Code, w.Body.String()
	}
	c, b := save(`{"name":"nginx","kind":"metrics","target":"http://10.0.0.5/metrics","config":{"metrics":["up"]},"auth":{"bearer":"s3cr3t-token"}}`)
	if c != 400 || !strings.Contains(b, "https") {
		t.Fatalf("plain http with credentials: %d %s", c, b)
	}
	c, b = save(`{"name":"nginx","kind":"metrics","target":"https://app.example/metrics","config":{"metrics":["up"]},"auth":{"bearer":"s3cr3t-token"}}`)
	if c != 200 || strings.Contains(b, "s3cr3t") || !strings.Contains(b, `"has_auth":true`) {
		t.Fatalf("save: %d %s", c, b)
	}
	ms, _ := s.Store.Monitors()
	m := ms[0]
	if m.Secret == "" || strings.Contains(m.Secret, "s3cr3t") {
		t.Fatalf("not sealed: %q", m.Secret)
	}
	if p, err := s.unseal(m.Secret, "monitor-auth"); err != nil || !strings.Contains(p, "s3cr3t-token") {
		t.Fatal("cannot unseal", err)
	}
	if _, err := s.unseal(m.Secret, "cloudflare"); err == nil {
		t.Fatal("sealed value usable for another purpose")
	}
	id := itoa(int(m.ID))
	// Moving the destination without re-entering credentials is refused.
	if c, b := save(`{"id":` + id + `,"name":"nginx","kind":"metrics","target":"https://evil.example/metrics","config":{"metrics":["up"]}}`); c != 400 || !strings.Contains(b, "re-enter") {
		t.Fatalf("credentials followed a new URL: %d %s", c, b)
	}
	if c, _ := save(`{"id":` + id + `,"name":"nginx","kind":"metrics","target":"https://evil.example/metrics","config":{"metrics":["up"]},"auth":{"bearer":""}}`); c != 400 {
		t.Fatalf("empty credentials let stored ones follow a new URL: %d", c)
	}
	// Unrelated edits keep them; clear_auth removes them.
	if c, b := save(`{"id":` + id + `,"name":"nginx 2","kind":"metrics","target":"https://app.example/metrics","config":{"metrics":["up","x"]}}`); c != 200 || !strings.Contains(b, `"has_auth":true`) {
		t.Fatalf("edit: %d %s", c, b)
	}
	if c, b := save(`{"id":` + id + `,"name":"nginx 2","kind":"metrics","target":"https://app.example/metrics","config":{"metrics":["up"]},"clear_auth":true}`); c != 200 || !strings.Contains(b, `"has_auth":false`) {
		t.Fatalf("clear: %d %s", c, b)
	}
}
