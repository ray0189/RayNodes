package integration

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/agentcore"
	"github.com/raynodes/raynodes/controller/server"
)

const testPub = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAdzCUm+QwV529aMF+to7IDdqDZDpQ5Se2kf7abUIcGcs=\n-----END PUBLIC KEY-----"

var releaseMu sync.Mutex

// asRelease makes the controller behave like a signed release build.
func asRelease(t *testing.T) {
	releaseMu.Lock()
	v, r, k := server.Version, server.ReleaseRepo, server.ReleasePubKey
	server.Version, server.ReleaseRepo, server.ReleasePubKey = "v9.9.9", "example/RayNodes", testPub
	t.Cleanup(func() { server.Version, server.ReleaseRepo, server.ReleasePubKey = v, r, k; releaseMu.Unlock() })
}

type tokenResp struct {
	ID, Command, Error string
	NeedAgentURL       bool `json:"need_agent_url"`
}

var tokenLine = regexp.MustCompile(`(?m)^token=([A-Za-z0-9_-]+)$`)

func (e *env) newToken(mode string) (tokenResp, string) {
	e.t.Helper()
	var r tokenResp
	if code := e.call("POST", "/api/enrol-tokens", map[string]string{"mode": mode, "agent_url": "https://nodes.test", "password": adminPW}, &r); code != 200 {
		e.t.Fatalf("create token: %d %s", code, r.Error)
	}
	m := tokenLine.FindStringSubmatch(r.Command)
	if m == nil {
		e.t.Fatalf("no token in command")
	}
	return r, m[1]
}

func TestInstallCommandGuards(t *testing.T) {
	e := newEnv(t)
	// dev build: refused even with valid re-authentication
	var r tokenResp
	if code := e.call("POST", "/api/enrol-tokens", map[string]string{"mode": "full", "agent_url": "https://nodes.test", "password": adminPW}, &r); code != 409 {
		t.Fatalf("dev build should refuse, got %d", code)
	}
	asRelease(t)
	if code := e.call("POST", "/api/enrol-tokens", map[string]string{"mode": "full", "agent_url": "https://nodes.test"}, nil); code == 200 {
		t.Fatal("token created without re-authentication")
	}
	if code := e.call("POST", "/api/enrol-tokens", map[string]string{"mode": "full", "agent_url": "https://nodes.test", "password": "wrong password!!"}, nil); code == 200 {
		t.Fatal("token created with wrong password")
	}
	if code := e.call("POST", "/api/enrol-tokens", map[string]string{"mode": "root-everything", "password": adminPW}, nil); code != 400 {
		t.Fatalf("bad mode accepted: %d", code)
	}
	if code := e.call("POST", "/api/enrol-tokens", map[string]string{"mode": "full", "agent_url": "https://x.test; rm -rf /", "password": adminPW}, nil); code != 400 {
		t.Fatalf("unsafe agent URL accepted: %d", code)
	}
	_, tok := e.newToken("monitor")
	if len(tok) != 43 {
		t.Fatalf("token should be 256 bits base64url (43 chars), got %d", len(tok))
	}
}

func TestTokenEnrolmentEndToEnd(t *testing.T) {
	asRelease(t)
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, tok := e.newToken("full")

	// The token must only appear in the heredoc body: never in a URL, argv or env.
	head := r.Command[:strings.Index(r.Command, "<<'raynodes-join'")]
	if strings.Contains(head, tok) {
		t.Fatal("token appears outside the stdin heredoc")
	}
	if !strings.HasPrefix(r.Command, " ") {
		t.Fatal("command should start with a space to stay out of shell history")
	}
	for _, want := range []string{"/releases/download/v9.9.9/install.sh", "openssl pkeyutl -verify", "fingerprint=" + e.srv.CA.Fingerprint(), "mode=full", "controller=https://nodes.test"} {
		if !strings.Contains(r.Command, want) {
			t.Fatalf("command missing %q", want)
		}
	}

	c := e.agentCfg()
	id, err := agentcore.Enrol(ctx, c, tok, func(agentcore.CodeInfo) { t.Error("token enrolment must not show a pairing code") })
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Status string
		NodeID string `json:"node_id"`
	}
	e.call("GET", "/api/enrol-tokens/"+r.ID, nil, &st)
	if st.Status != "connected" || st.NodeID != id {
		t.Fatalf("status %+v", st)
	}
	go agentcore.Run(ctx, c)
	e.waitOnline(id, true)

	// Single use: a second node with the same token is refused.
	c2 := e.agentCfg()
	if _, err := agentcore.Enrol(ctx, c2, tok, func(agentcore.CodeInfo) {}); !errors.Is(err, agentcore.ErrDenied) {
		t.Fatalf("reused token: %v", err)
	}
	// Random and malformed tokens are refused.
	for _, bad := range []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short", tok + "x"} {
		if _, err := agentcore.Enrol(ctx, e.agentCfg(), bad, func(agentcore.CodeInfo) {}); !errors.Is(err, agentcore.ErrDenied) {
			t.Fatalf("bad token %q: %v", bad, err)
		}
	}
	// The token never reaches the audit log.
	var audit []map[string]any
	e.call("GET", "/api/audit", nil, &audit)
	sawUse := false
	for _, a := range audit {
		for _, v := range a {
			if s, ok := v.(string); ok && strings.Contains(s, tok) {
				t.Fatal("token leaked into audit log")
			}
		}
		if a["action"] == "enrol_token.use" && a["outcome"] == "success" {
			sawUse = true
		}
	}
	if !sawUse {
		t.Fatal("token use not audited")
	}
	// Immediate revocation still applies to token-enrolled nodes.
	if code := e.call("POST", "/api/nodes/"+id+"/revoke", map[string]string{"password": adminPW}, nil); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	time.Sleep(3 * time.Second) // allow reconnect attempts
	if n, _ := e.srv.Store.GetNode(id); n.Status != "revoked" {
		t.Fatal("not revoked")
	}
	var nl nodeList
	e.call("GET", "/api/nodes", nil, &nl)
	if len(nl) != 0 {
		t.Fatalf("revoked node still listed or connected: %+v", nl)
	}
}

func TestTokenExpiresAfterTenMinutes(t *testing.T) {
	asRelease(t)
	var mu sync.Mutex
	now := time.Now()
	e := newEnvCfg(t, func(c *server.Config) {
		c.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	})
	r, tok := e.newToken("full")
	mu.Lock()
	now = now.Add(server.EnrolTokenTTL + time.Second)
	mu.Unlock()
	if _, err := agentcore.Enrol(context.Background(), e.agentCfg(), tok, func(agentcore.CodeInfo) {}); !errors.Is(err, agentcore.ErrDenied) {
		t.Fatalf("expired token: %v", err)
	}
	var st struct{ Status string }
	e.call("GET", "/api/enrol-tokens/"+r.ID, nil, &st)
	if st.Status != "expired" {
		t.Fatalf("status %q", st.Status)
	}
}
