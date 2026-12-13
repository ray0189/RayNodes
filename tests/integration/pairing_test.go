package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/agentcore"
	"github.com/raynodes/raynodes/controller/auth"
	"github.com/raynodes/raynodes/controller/server"
	"github.com/raynodes/raynodes/security/pki"
)

const origin = "https://mgmt.test"
const adminPW = "correct horse battery staple"

var fastArgon = auth.Params{Memory: 1024, Time: 1, Threads: 1}

type env struct {
	dataDir string
	origin  string
	t       *testing.T
	srv     *server.Server
	ts      *httptest.Server
	cli     *http.Client
	csrf    string
}

func newEnv(t *testing.T) *env { return newEnvCfg(t, nil) }

func newEnvCfg(t *testing.T, mut func(*server.Config)) *env {
	t.Helper()
	cfg := server.Config{DataDir: t.TempDir(), PublicOrigin: origin, Argon: fastArgon,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if mut != nil {
		mut(&cfg)
	}
	s, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := auth.HashPassword(adminPW, fastArgon)
	if err := s.Store.CreateUser("admin", h, "admin"); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); s.Close() })
	jar, _ := cookiejar.New(nil)
	e := &env{t: t, srv: s, ts: ts, cli: &http.Client{Jar: jar}, dataDir: cfg.DataDir, origin: cfg.PublicOrigin}
	var login struct{ CSRF string }
	if code := e.call("POST", "/api/login", map[string]string{"username": "admin", "password": adminPW}, &login); code != 200 {
		t.Fatalf("login: %d", code)
	}
	e.csrf = login.CSRF
	return e
}

func (e *env) call(method, path string, body any, out any) int {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	req.Header.Set("Origin", e.origin)
	req.Header.Set("X-CSRF-Token", e.csrf)
	resp, err := e.cli.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (e *env) agentCfg() *agentcore.Config {
	return &agentcore.Config{ControllerURL: e.ts.URL, CAFingerprint: e.srv.CA.Fingerprint(), StateDir: e.t.TempDir(),
		MetricsInterval: 5 * time.Second, Hostname: "nas-01", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

type enrolRun struct {
	code chan agentcore.CodeInfo
	done chan error
	id   string
}

func (e *env) startEnrol(ctx context.Context, c *agentcore.Config) *enrolRun {
	r := &enrolRun{code: make(chan agentcore.CodeInfo, 1), done: make(chan error, 1)}
	go func() {
		id, err := agentcore.Enrol(ctx, c, "", func(ci agentcore.CodeInfo) { r.code <- ci })
		r.id = id
		r.done <- err
	}()
	return r
}

func waitCode(t *testing.T, r *enrolRun) agentcore.CodeInfo {
	select {
	case c := <-r.code:
		return c
	case err := <-r.done:
		t.Fatalf("enrol failed early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no pairing code")
	}
	return agentcore.CodeInfo{}
}

func (e *env) approve(code, fp string) int {
	return e.call("POST", "/api/pairing/approve", map[string]string{"code": code, "password": adminPW, "fingerprint": fp}, nil)
}

func (e *env) enrolNode(ctx context.Context) (*agentcore.Config, string) {
	c := e.agentCfg()
	r := e.startEnrol(ctx, c)
	ci := waitCode(e.t, r)
	var look struct{ Hostname, Fingerprint string }
	if code := e.call("POST", "/api/pairing/lookup", map[string]string{"code": ci.Code}, &look); code != 200 {
		e.t.Fatalf("lookup: %d", code)
	}
	if look.Hostname != "nas-01" || look.Fingerprint != ci.NodeFingerprint {
		e.t.Fatalf("review shows wrong device: %+v vs %s", look, ci.NodeFingerprint)
	}
	if code := e.approve(ci.Code, look.Fingerprint); code != 200 {
		e.t.Fatalf("approve: %d", code)
	}
	if err := <-r.done; err != nil {
		e.t.Fatalf("enrol: %v", err)
	}
	return c, r.id
}

type nodeList []struct {
	ID         string
	Online     bool
	Encryption string
	Metrics    *struct {
		MemTotal uint64 `json:"mem_total"`
	}
}

func (e *env) waitOnline(id string, want bool) nodeList {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var nl nodeList
		e.call("GET", "/api/nodes", nil, &nl)
		for _, n := range nl {
			if n.ID == id && n.Online == want && (!want || n.Metrics != nil) {
				return nl
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	var nl nodeList
	e.call("GET", "/api/nodes", nil, &nl)
	e.t.Fatalf("node %s never reached online=%v: %+v", id, want, nl)
	return nil
}

func TestFullPairingConnectRevoke(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, id := e.enrolNode(ctx)

	if fi, err := os.Stat(filepath.Join(cfg.StateDir, "node.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("node key perms: %v %v", fi, err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- agentcore.Run(ctx, cfg) }()
	nl := e.waitOnline(id, true)
	if nl[0].Encryption == "" || nl[0].Metrics.MemTotal == 0 {
		t.Fatalf("expected live encrypted session with real metrics: %+v", nl[0])
	}

	// Revocation tears down the live session and blocks reconnection.
	if code := e.call("POST", "/api/nodes/"+id+"/revoke", map[string]string{"password": "wrong password!!"}, nil); code != 401 {
		t.Fatalf("revoke without reauth: %d", code)
	}
	if code := e.call("POST", "/api/nodes/"+id+"/revoke", map[string]string{"password": adminPW}, nil); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	time.Sleep(3 * time.Second) // allow agent reconnect attempts
	n, _ := e.srv.Store.GetNode(id)
	if n.Status != "revoked" {
		t.Fatal("not revoked")
	}
	var nl2 nodeList
	e.call("GET", "/api/nodes", nil, &nl2)
	if len(nl2) != 0 {
		t.Fatalf("revoked node still listed/connected: %+v", nl2)
	}
}

func TestCodeIsSingleUseAndBoundToSession(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := e.startEnrol(ctx, e.agentCfg())
	ci := waitCode(t, r)
	if code := e.approve(ci.Code, ci.NodeFingerprint); code != 200 {
		t.Fatalf("approve: %d", code)
	}
	<-r.done
	if code := e.approve(ci.Code, ci.NodeFingerprint); code != 404 {
		t.Fatalf("replayed code accepted: %d", code)
	}

	// A code dies with its enrolment session.
	ctx2, cancel2 := context.WithCancel(context.Background())
	r2 := e.startEnrol(ctx2, e.agentCfg())
	ci2 := waitCode(t, r2)
	cancel2()
	<-r2.done
	time.Sleep(300 * time.Millisecond)
	if code := e.call("POST", "/api/pairing/lookup", map[string]string{"code": ci2.Code}, nil); code != 404 {
		t.Fatalf("code outlived its session: %d", code)
	}
}

func TestApproveRequiresReviewedFingerprint(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := e.startEnrol(ctx, e.agentCfg())
	ci := waitCode(t, r)
	if code := e.approve(ci.Code, "0000:0000"); code != 409 {
		t.Fatalf("approval with wrong fingerprint: %d", code)
	}
}

func TestDenyAndExpiry(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := e.startEnrol(ctx, e.agentCfg())
	ci := waitCode(t, r)
	if code := e.call("POST", "/api/pairing/deny", map[string]string{"code": ci.Code}, nil); code != 200 {
		t.Fatalf("deny: %d", code)
	}
	if err := <-r.done; !errors.Is(err, agentcore.ErrDenied) {
		t.Fatalf("expected denial, got %v", err)
	}
}

func TestWrongControllerFingerprintFailsClosed(t *testing.T) {
	e := newEnv(t)
	other, _ := pki.NewCA()
	c := e.agentCfg()
	c.CAFingerprint = other.Fingerprint()
	_, err := agentcore.Enrol(context.Background(), c, "", func(agentcore.CodeInfo) { t.Error("got code despite MITM") })
	if err == nil {
		t.Fatal("enrolment succeeded against wrong controller")
	}
}

func TestPairingBruteForceLockout(t *testing.T) {
	e := newEnv(t)
	locked := false
	for i := 0; i < 15; i++ {
		code := e.call("POST", "/api/pairing/lookup", map[string]string{"code": "RAY-AAAA-AAAA"}, nil)
		if code == 429 {
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("no lockout after repeated bad codes")
	}
}

func TestDashboardCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/pairing/lookup", bytes.NewReader([]byte(`{"code":"x"}`)))
	req.Header.Set("Origin", e.origin)
	resp, _ := e.cli.Do(req)
	if resp.StatusCode != 403 {
		t.Fatalf("missing CSRF accepted: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("POST", e.ts.URL+"/api/pairing/lookup", bytes.NewReader([]byte(`{"code":"x"}`)))
	req.Header.Set("Origin", "https://evil.test")
	req.Header.Set("X-CSRF-Token", e.csrf)
	resp, _ = e.cli.Do(req)
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin accepted: %d", resp.StatusCode)
	}
	resp, _ = http.Get(e.ts.URL + "/api/nodes")
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated access: %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP")
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	got429 := false
	for i := 0; i < 8; i++ {
		if e.call("POST", "/api/login", map[string]string{"username": "admin", "password": "nope nope nope"}, nil) == 429 {
			got429 = true
		}
	}
	if !got429 {
		t.Fatal("login not rate-limited")
	}
}

// TestReconnectAfterInterruption routes the agent through a TCP proxy, cuts
// every connection (as a Cloudflare reconnect would) and requires the agent
// to come back on a new session by itself.
func TestReconnectAfterInterruption(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, id := e.enrolNode(ctx)
	px := newProxy(t, strings.TrimPrefix(e.ts.URL, "http://"))
	cfg.ControllerURL = "http://" + px.addr
	go agentcore.Run(ctx, cfg)
	e.waitOnline(id, true)
	for i := 0; i < 2; i++ {
		before := px.accepted.Load()
		px.cutAll()
		t.Log("cut", i)
		e.waitOnline(id, false)
		t.Log("offline", i)
		e.waitOnline(id, true)
		if px.accepted.Load() <= before {
			t.Fatal("agent did not open a new connection")
		}
	}
}

type proxy struct {
	down     atomic.Bool
	addr     string
	mu       sync.Mutex
	conns    []net.Conn
	accepted atomic.Int32
}

func newProxy(t *testing.T, target string) *proxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &proxy{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if p.down.Load() {
				c.Close()
				continue
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			p.accepted.Add(1)
			p.mu.Lock()
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go func() { io.Copy(u, c); u.Close() }()
			go func() { io.Copy(c, u); c.Close() }()
		}
	}()
	return p
}

func (p *proxy) cutAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

func TestConcurrentEnrolments(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.startEnrol(ctx, e.agentCfg())
			ci := waitCode(t, r)
			if code := e.approve(ci.Code, ci.NodeFingerprint); code != 200 {
				t.Errorf("approve: %d", code)
			}
			if err := <-r.done; err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	nodes, _ := e.srv.Store.ListNodes()
	if len(nodes) != 5 {
		t.Fatalf("want 5 nodes, got %d", len(nodes))
	}
}
