package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pquerna/otp/totp"
	"github.com/raynodes/raynodes/agent/agentcore"
	"github.com/raynodes/raynodes/agent/ops"
)

// node enrols and runs an agent with the given policy, returning its ID.
func (e *env) node(ctx context.Context, host string, p ops.Policy, mutate ...func(*agentcore.Config)) (string, *agentcore.Config) {
	e.t.Helper()
	c := e.agentCfg()
	c.Hostname, c.Policy = host, p
	for _, m := range mutate {
		m(c)
	}
	r := e.startEnrol(ctx, c)
	ci := waitCode(e.t, r)
	if code := e.approve(ci.Code, ci.NodeFingerprint); code != 200 {
		e.t.Fatalf("approve: %d", code)
	}
	if err := <-r.done; err != nil {
		e.t.Fatal(err)
	}
	go agentcore.Run(ctx, c)
	e.waitOnline(r.id, true)
	return r.id, c
}

type opResp struct {
	code int
	body map[string]any
	raw  []byte
}

func (e *env) op(node, op string, args any, pw string) opResp {
	b, _ := json.Marshal(map[string]any{"op": op, "args": args, "password": pw})
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/nodes/"+node+"/op", bytes.NewReader(b))
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", e.csrf)
	resp, err := e.cli.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	json.Unmarshal(raw, &m)
	return opResp{resp.StatusCode, m, raw}
}

func (e *env) loginAs(user, pw, code string) (*env, int) {
	jar, _ := cookiejar.New(nil)
	e2 := &env{t: e.t, srv: e.srv, ts: e.ts, cli: &http.Client{Jar: jar}, origin: e.origin, dataDir: e.dataDir}
	var login struct{ CSRF string }
	c := e2.call("POST", "/api/login", map[string]string{"username": user, "password": pw, "totp": code}, &login)
	e2.csrf = login.CSRF
	return e2, c
}

func TestNodePolicyBlocksEvenAdmins(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := e.node(ctx, "locked", ops.Policy{})
	for _, op := range []string{"exec.run", "files.list", "svc.list", "docker.ps"} {
		r := e.op(id, op, map[string]string{"command": "id", "path": "/"}, adminPW)
		if r.code == 200 || !strings.Contains(string(r.raw), "node policy") {
			t.Fatalf("%s not blocked by node policy: %d %s", op, r.code, r.raw)
		}
	}
	if r := e.op(id, "proc.list", nil, ""); r.code != 200 {
		t.Fatalf("monitoring should work: %d %s", r.code, r.raw)
	}
}

func TestExecFilesAndConfirmations(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := t.TempDir()
	root, _ = filepath.EvalSymlinks(root)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s3cret"), 0o600)
	os.Symlink(outside, filepath.Join(root, "escape"))
	id, _ := e.node(ctx, "worker", ops.Policy{AllowTerminal: true, AllowFiles: true, FileRoots: []string{root}})

	if r := e.op(id, "exec.run", map[string]string{"command": "echo hello"}, ""); r.code != 401 {
		t.Fatalf("dangerous op without password: %d", r.code)
	}
	r := e.op(id, "exec.run", map[string]string{"command": "echo hello"}, adminPW)
	if r.code != 200 || strings.TrimSpace(r.body["output"].(string)) != "hello" {
		t.Fatalf("exec: %d %s", r.code, r.raw)
	}
	p := filepath.Join(root, "a.txt")
	if r := e.op(id, "files.write", map[string]string{"path": p, "content": "v1"}, ""); r.code != 200 {
		t.Fatalf("write: %s", r.raw)
	}
	if r := e.op(id, "files.read", map[string]string{"path": p}, ""); r.body["content"] != "v1" {
		t.Fatalf("read: %s", r.raw)
	}
	for _, bad := range []string{filepath.Join(outside, "secret"), filepath.Join(root, "escape", "secret"), root + "/../" + filepath.Base(outside) + "/secret"} {
		if r := e.op(id, "files.read", map[string]string{"path": bad}, ""); r.code == 200 {
			t.Fatalf("read outside root allowed: %s", bad)
		}
	}
	if r := e.op(id, "files.delete", map[string]string{"path": root}, adminPW); r.code == 200 {
		t.Fatal("deleting a file root allowed")
	}
	// upload + download round trip
	payload := bytes.Repeat([]byte("0123456789"), 100000)
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/nodes/"+id+"/upload?path="+filepath.Join(root, "big.bin"), bytes.NewReader(payload))
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", e.csrf)
	resp, err := e.cli.Do(req)
	if err != nil || resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("upload: %v %s", err, b)
	}
	resp, _ = e.cli.Get(e.ts.URL + "/api/nodes/" + id + "/download?path=" + filepath.Join(root, "big.bin"))
	got, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(got, payload) {
		t.Fatalf("download mismatch: %d bytes", len(got))
	}
	// unknown and controller-internal ops are refused
	if r := e.op(id, "fwd.dial", map[string]string{}, adminPW); r.code != 400 {
		t.Fatalf("internal op exposed: %d", r.code)
	}
	if r := e.op(id, "rm.everything", nil, adminPW); r.code != 400 {
		t.Fatalf("unknown op: %d", r.code)
	}
}

func TestTerminalOverWebSocket(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := e.node(ctx, "term", ops.Policy{AllowTerminal: true})
	var tk struct{ Ticket string }
	if c := e.call("POST", "/api/ws-ticket", map[string]any{"node": id, "op": "terminal", "args": map[string]int{"cols": 80, "rows": 24}}, &tk); c != 200 {
		t.Fatalf("ticket: %d", c)
	}
	u := "ws" + strings.TrimPrefix(e.ts.URL, "http") + "/api/ws?ticket=" + tk.Ticket
	c, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: e.cli, HTTPHeader: http.Header{"Origin": {origin}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":30}`))
	c.Write(ctx, websocket.MessageBinary, []byte("echo RAY$((40+2))\n"))
	var buf strings.Builder
	rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
	defer rcancel()
	for !strings.Contains(buf.String(), "RAY42") {
		_, p, err := c.Read(rctx)
		if err != nil {
			t.Fatalf("terminal output never arrived: %q", buf.String())
		}
		buf.Write(p)
	}
	// tickets are single-use
	if _, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: e.cli, HTTPHeader: http.Header{"Origin": {origin}}}); err == nil {
		t.Fatal("ticket reused")
	}
}

func TestPerNodePermissions(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, _ := e.node(ctx, "node-a", ops.Policy{AllowTerminal: true})
	b, _ := e.node(ctx, "node-b", ops.Policy{AllowTerminal: true})
	if c := e.call("POST", "/api/users", map[string]string{"username": "ops", "new_password": "operator-password-1", "role": "operator", "password": adminPW}, nil); c != 200 {
		t.Fatalf("create user: %d", c)
	}
	var users []struct {
		ID       int64
		Username string
	}
	e.call("GET", "/api/users", nil, &users)
	var uid int64
	for _, u := range users {
		if u.Username == "ops" {
			uid = u.ID
		}
	}
	e.call("POST", fmt.Sprintf("/api/users/%d", uid), map[string]any{"password": adminPW, "grants": []map[string]any{{"node_id": a, "caps": []string{"terminal"}}}}, nil)
	o, code := e.loginAs("ops", "operator-password-1", "")
	if code != 200 {
		t.Fatalf("operator login %d", code)
	}
	var nl []struct{ ID string }
	o.call("GET", "/api/nodes", nil, &nl)
	if len(nl) != 1 || nl[0].ID != a {
		t.Fatalf("operator sees wrong nodes: %+v", nl)
	}
	if r := o.op(a, "exec.run", map[string]string{"command": "true"}, "operator-password-1"); r.code != 200 {
		t.Fatalf("granted op failed: %d %s", r.code, r.raw)
	}
	if r := o.op(b, "exec.run", map[string]string{"command": "true"}, "operator-password-1"); r.code != 403 {
		t.Fatalf("ungranted node allowed: %d", r.code)
	}
	if r := o.op(a, "svc.list", nil, ""); r.code != 403 {
		t.Fatalf("ungranted capability allowed: %d", r.code)
	}
	if c := o.call("GET", "/api/users", nil, nil); c != 403 {
		t.Fatalf("operator reached admin API: %d", c)
	}
}

func TestHelperEnforcesItsOwnPolicy(t *testing.T) {
	// As root the helper needs its service account; as another user it
	// (correctly) rejects any agent that isn't that account.
	_, err := user.Lookup("raynodes")
	if (os.Geteuid() == 0) != (err == nil) {
		t.Skip("needs root with a raynodes user, or a non-root user without one")
	}
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir, _ := os.MkdirTemp("/tmp", "rnh")
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "h.sock")
	cfgPath := filepath.Join(dir, "agent.json")
	// The helper's (root-owned) policy allows terminal but NOT files.
	hc := &agentcore.Config{HelperSocket: sock, Policy: ops.Policy{AllowTerminal: true, TerminalUser: "nobody"}}
	b, _ := json.Marshal(hc)
	os.WriteFile(cfgPath, b, 0o644)
	go agentcore.RunHelper(ctx, cfgPath, hc)
	time.Sleep(200 * time.Millisecond)
	// A tampered agent process claims files are allowed.
	id, _ := e.node(ctx, "helped", ops.Policy{AllowTerminal: true, AllowFiles: true, FileRoots: []string{"/"}}, func(c *agentcore.Config) { c.HelperSocket = sock })
	if r := e.op(id, "exec.run", map[string]string{"command": "echo via-helper"}, adminPW); r.code != 200 || !strings.Contains(r.body["output"].(string), "via-helper") {
		t.Fatalf("helper exec: %d %s", r.code, r.raw)
	}
	if r := e.op(id, "files.list", map[string]string{"path": "/"}, ""); r.code == 200 || !strings.Contains(string(r.raw), "node policy") {
		t.Fatalf("helper did not enforce its own policy: %d %s", r.code, r.raw)
	}
}

func echoServer(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func freePort(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func TestNodeToNodeForward(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target := echoServer(t)
	src, _ := e.node(ctx, "nas", ops.Policy{AllowNetwork: true})
	dst, _ := e.node(ctx, "vps", ops.Policy{AllowNetwork: true, NetworkAllow: []string{target}})
	port := freePort(t)
	if c := e.call("POST", "/api/forwards", map[string]any{"name": "echo", "src_node": src, "listen_port": port, "dst_node": dst, "target": target, "password": adminPW}, nil); c != 200 {
		t.Fatalf("create forward: %d", c)
	}
	var conn net.Conn
	var err error
	for i := 0; i < 50; i++ {
		if conn, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("forward listener never came up: %v", err)
	}
	defer conn.Close()
	conn.Write([]byte("ping through two nodes"))
	buf := make([]byte, 64)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := io.ReadAtLeast(conn, buf, len("ping through two nodes"))
	if err != nil || string(buf[:n]) != "ping through two nodes" {
		t.Fatalf("echo via forward: %q %v", buf[:n], err)
	}

	// A forward to a target the destination did not allow-list fails.
	port2 := freePort(t)
	e.call("POST", "/api/forwards", map[string]any{"name": "bad", "src_node": src, "listen_port": port2, "dst_node": dst, "target": "127.0.0.1:22", "password": adminPW}, nil)
	time.Sleep(time.Second)
	c2, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port2))
	if err == nil {
		c2.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, _ := c2.Read(buf); n > 0 {
			t.Fatal("disallowed target reachable")
		}
		c2.Close()
	}
}

func TestTOTPAndRecovery(t *testing.T) {
	e := newEnv(t)
	var setup struct{ Secret string }
	e.call("POST", "/api/me/totp/setup", map[string]any{}, &setup)
	code, _ := totp.GenerateCode(setup.Secret, time.Now())
	var en struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if c := e.call("POST", "/api/me/totp/enable", map[string]string{"password": adminPW, "code": code}, &en); c != 200 || len(en.RecoveryCodes) != 10 {
		t.Fatalf("enable: %d", c)
	}
	if _, c := e.loginAs("admin", adminPW, ""); c != 401 {
		t.Fatalf("login without TOTP: %d", c)
	}
	if _, c := e.loginAs("admin", adminPW, code); c != 200 {
		// The enable step burned this code; the next step is needed.
		next, _ := totp.GenerateCode(setup.Secret, time.Now().Add(30*time.Second))
		if _, c := e.loginAs("admin", adminPW, next); c != 200 {
			t.Fatalf("login with next TOTP step: %d", c)
		}
		if _, c := e.loginAs("admin", adminPW, next); c != 401 {
			t.Fatalf("TOTP replay accepted: %d", c)
		}
	} else {
		t.Fatal("TOTP code reused after enable")
	}
	jar, _ := cookiejar.New(nil)
	e2 := &env{t: t, srv: e.srv, ts: e.ts, cli: &http.Client{Jar: jar}, origin: e.origin}
	if c := e2.call("POST", "/api/login", map[string]string{"username": "admin", "password": adminPW, "recovery_code": en.RecoveryCodes[0]}, nil); c != 200 {
		t.Fatalf("recovery login: %d", c)
	}
	if c := e2.call("POST", "/api/login", map[string]string{"username": "admin", "password": adminPW, "recovery_code": en.RecoveryCodes[0]}, nil); c != 401 {
		t.Fatalf("recovery code reused: %d", c)
	}
}

func TestOfflineAlertAndTasks(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	actx, acancel := context.WithCancel(context.Background())
	id, _ := e.node(actx, "flappy", ops.Policy{AllowTerminal: true})
	e.call("POST", "/api/alert-rules", map[string]any{"name": "fast offline", "kind": "offline", "threshold": 0, "duration_sec": 0, "node_id": "*", "enabled": true}, nil)
	go e.srv.RunAlerts(ctx, 100*time.Millisecond)

	// scheduled task, run now
	var task struct{ ID int64 }
	if c := e.call("POST", "/api/tasks", map[string]any{"name": "uptime", "schedule": "*/5 * * * *", "command": "echo task-ok", "nodes": []string{id}, "enabled": true, "password": adminPW}, &task); c != 200 {
		t.Fatalf("save task: %d", c)
	}
	var res []struct{ Output, Error string }
	e.call("POST", "/api/tasks", map[string]any{"id": task.ID, "run_now": true, "password": adminPW}, &res)
	if len(res) != 1 || !strings.Contains(res[0].Output, "task-ok") {
		t.Fatalf("run now: %+v", res)
	}
	var runs []struct {
		ExitCode int `json:"exit_code"`
	}
	e.call("GET", fmt.Sprintf("/api/tasks/%d/runs", task.ID), nil, &runs)
	if len(runs) != 1 {
		t.Fatalf("task run not recorded: %+v", runs)
	}

	acancel() // node goes offline
	e.waitOnline(id, false)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var as []struct {
			NodeID string `json:"node_id"`
		}
		e.call("GET", "/api/alerts", nil, &as)
		for _, a := range as {
			if a.NodeID == id {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("offline alert never opened")
}
