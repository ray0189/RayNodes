package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

var ErrOffline = errors.New("node is offline")

// internalOps are only ever issued by the controller itself.
var internalOps = map[string]bool{"fwd.dial": true, "fwd.config": true, "sec.fim": true, "sec.logins": true,
	"backup.run": true, "backup.snapshots": true, "backup.ls": true, "backup.restore": true, "backup.check": true, "backup.forget": true,
	"av.scan": true, "av.quarantine": true, "av.release": true, "av.delete": true, "av.list": true, "av.status": true, "app.deploy": true} // controller-only

// can enforces role and per-node grants. The frontend is never trusted.
func (s *Server) can(u *store.User, nodeID, cap string) bool {
	if u.Role == "admin" {
		return true
	}
	if u.Role == "viewer" && cap != protocol.CapMonitor {
		return false
	}
	gs, err := s.Store.Grants(u.ID)
	if err != nil {
		return false
	}
	for _, g := range gs {
		if g.NodeID != nodeID && g.NodeID != "*" {
			continue
		}
		if cap == protocol.CapMonitor {
			return true
		}
		for _, c := range g.Caps {
			if c == cap {
				return true
			}
		}
	}
	return false
}

// nodeOp sends an operation to a node over its encrypted session. For stream
// ops the open stream is returned; the caller must close it.
func (s *Server) nodeOp(ctx context.Context, nodeID, actor, op string, args any, timeout time.Duration) (net.Conn, json.RawMessage, error) {
	if protocol.Ops[op].Internal {
		return nil, nil, errors.New("operation is internal to the node")
	}
	if m := moduleOfOp(op); m != "" && !s.modOn(m) {
		return nil, nil, errors.New("the " + m + " module is disabled")
	}
	ac := s.hub.get(nodeID)
	if ac == nil {
		return nil, nil, ErrOffline
	}
	st, err := ac.sess.OpenStream()
	if err != nil {
		return nil, nil, ErrOffline
	}
	raw, err := json.Marshal(args)
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	if frame.WriteJSON(st, protocol.StreamHeader{Type: protocol.StreamOp}) != nil || frame.WriteJSON(st, protocol.OpRequest{Op: op, Actor: actor, Args: raw}) != nil {
		st.Close()
		return nil, nil, ErrOffline
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	st.SetReadDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { st.Close() })
	var resp protocol.OpResponse
	err = frame.ReadJSON(st, &resp, frame.DefaultMax)
	stop()
	if err != nil {
		st.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("node did not respond: %w", err)
	}
	if !resp.OK {
		st.Close()
		return nil, nil, errors.New(resp.Error)
	}
	st.SetReadDeadline(time.Time{})
	if protocol.Ops[op].Stream {
		return st, resp.Result, nil
	}
	st.Close()
	return nil, resp.Result, nil
}

func opTimeout(op string, args json.RawMessage) time.Duration {
	switch op {
	case "exec.run":
		var a struct {
			TimeoutSec int `json:"timeout_sec"`
		}
		json.Unmarshal(args, &a)
		if a.TimeoutSec <= 0 || a.TimeoutSec > 3600 {
			a.TimeoutSec = 300
		}
		return time.Duration(a.TimeoutSec+30) * time.Second
	case "pkg.refresh", "agent.update":
		return 15 * time.Minute
	}
	return 2 * time.Minute
}

var secretArg = regexp.MustCompile(`(?i)"(content|password|secret|token)"\s*:\s*"(?:[^"\\]|\\.)*"`)

// auditDetail summarises args without file contents or secret-looking fields.
func auditDetail(op string, args json.RawMessage) string {
	if op == "docker.compose.write" {
		// Compose files often hold secrets: record what changed, not the content.
		var a struct{ Project, File, Content string }
		_ = json.Unmarshal(args, &a)
		h := sha256.Sum256([]byte(a.Content))
		return fmt.Sprintf("%s project=%s file=%s bytes=%d sha256=%x", op, truncate(a.Project, 80), truncate(a.File, 200), len(a.Content), h[:8])
	}
	d := secretArg.ReplaceAllString(string(args), `"$1":"<redacted>"`)
	if len(d) > 400 {
		d = d[:400] + "…"
	}
	return op + " " + d
}

type confirm struct {
	Password string `json:"password"`
	TOTP     string `json:"totp"`
}

func (s *Server) handleOp(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Op   string          `json:"op"`
		Args json.RawMessage `json:"args"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	nodeID := r.PathValue("id")
	spec, ok := protocol.Ops[req.Op]
	if !ok || spec.Stream || spec.Internal || internalOps[req.Op] {
		writeErr(w, 400, "unknown or non-RPC operation")
		return
	}
	if !s.can(rc.user, nodeID, spec.Cap) {
		s.audit(rc.user.Username, "op.denied", nodeID, "failure", req.Op, rc.ip)
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	if spec.Dangerous && !s.reauth(w, rc, req.confirm) {
		return
	}
	_, res, err := s.nodeOp(r.Context(), nodeID, rc.user.Username, req.Op, req.Args, opTimeout(req.Op, req.Args))
	if spec.Cap != protocol.CapMonitor || spec.Dangerous {
		s.audit(rc.user.Username, "op", nodeID, outcome(err), auditDetail(req.Op, req.Args), rc.ip)
	}
	if err != nil {
		code := 502
		if errors.Is(err, ErrOffline) {
			code = 409
		}
		writeErr(w, code, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if len(res) == 0 {
		res = []byte("null")
	}
	w.Write(res)
}

func outcome(err error) string {
	if err != nil {
		return "failure: " + truncate(err.Error(), 200)
	}
	return "success"
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ---- WebSocket streams (terminal, logs, package upgrades, compose)

type wsTicket struct {
	userID  int64
	sess    string
	node    string
	op      string
	args    json.RawMessage
	expires time.Time
}

type ticketStore struct {
	mu sync.Mutex
	m  map[string]*wsTicket
}

func (t *ticketStore) put(k string, v *wsTicket) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*wsTicket{}
	}
	for key, x := range t.m {
		if time.Now().After(x.expires) {
			delete(t.m, key)
		}
	}
	t.m[k] = v
}

func (t *ticketStore) take(k string) *wsTicket {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.m[k]
	delete(t.m, k)
	if v == nil || time.Now().After(v.expires) {
		return nil
	}
	return v
}

var wsStreamOps = map[string]bool{"terminal": true, "logs.follow": true, "docker.logs": true, "pkg.upgrade": true, "docker.stack": true}

func (s *Server) handleWSTicket(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Node string          `json:"node"`
		Op   string          `json:"op"`
		Args json.RawMessage `json:"args"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	spec, ok := protocol.Ops[req.Op]
	if !ok || !wsStreamOps[req.Op] {
		writeErr(w, 400, "invalid stream operation")
		return
	}
	if !s.can(rc.user, req.Node, spec.Cap) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	if spec.Dangerous && !s.reauth(w, rc, req.confirm) {
		return
	}
	k := randomHex(32)
	s.tickets.put(k, &wsTicket{userID: rc.user.ID, sess: string(rc.hash), node: req.Node, op: req.Op, args: req.Args, expires: time.Now().Add(30 * time.Second)})
	writeJSON(w, 200, map[string]string{"ticket": k})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if !s.originOK(r) {
		writeErr(w, 403, "origin not allowed")
		return
	}
	t := s.tickets.take(r.URL.Query().Get("ticket"))
	if t == nil || t.userID != rc.user.ID || t.sess != string(rc.hash) {
		writeErr(w, 403, "invalid or expired ticket")
		return
	}
	// Origin was verified above against the configured public origin.
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	c.SetReadLimit(256 << 10)
	defer c.CloseNow()
	ctx := r.Context()
	st, _, err := s.nodeOp(ctx, t.node, rc.user.Username, t.op, t.args, 30*time.Second)
	s.audit(rc.user.Username, "stream.open", t.node, outcome(err), auditDetail(t.op, t.args), rc.ip)
	if err != nil {
		c.Write(ctx, websocket.MessageText, []byte("\r\n[error] "+err.Error()+"\r\n"))
		c.Close(websocket.StatusPolicyViolation, truncate(err.Error(), 100))
		return
	}
	defer st.Close()
	start := time.Now()
	if t.op == "terminal" {
		s.pipeTerminal(ctx, c, st)
	} else {
		s.pipeOutput(ctx, c, st)
	}
	s.audit(rc.user.Username, "stream.close", t.node, "success", fmt.Sprintf("%s after %s", t.op, time.Since(start).Round(time.Second)), rc.ip)
}

func (s *Server) pipeOutput(ctx context.Context, c *websocket.Conn, st net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // browser closed -> stop
		for {
			if _, _, err := c.Read(ctx); err != nil {
				cancel()
				st.Close()
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := st.Read(buf)
		if n > 0 && c.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
			return
		}
		if err != nil {
			c.Close(websocket.StatusNormalClosure, "")
			return
		}
	}
}

func (s *Server) pipeTerminal(ctx context.Context, c *websocket.Conn, st net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer cancel()
		defer st.Close()
		for {
			typ, p, err := c.Read(ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				if protocol.WriteTermFrame(st, protocol.TermData, p) != nil {
					return
				}
				continue
			}
			var m struct {
				Type string `json:"type"`
				protocol.TermResizeMsg
			}
			if json.Unmarshal(p, &m) == nil && m.Type == "resize" {
				b, _ := json.Marshal(m.TermResizeMsg)
				protocol.WriteTermFrame(st, protocol.TermResize, b)
			}
		}
	}()
	for {
		typ, p, err := protocol.ReadTermFrame(st)
		if err != nil {
			c.Close(websocket.StatusNormalClosure, "session ended")
			return
		}
		if typ == protocol.TermData && c.Write(ctx, websocket.MessageBinary, p) != nil {
			return
		}
	}
}

// ---- file transfer

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	node, path := r.PathValue("id"), r.URL.Query().Get("path")
	if !s.can(rc.user, node, protocol.CapFiles) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	if r.Header.Get("Range") != "" || r.URL.Query().Get("resumable") == "1" {
		s.handleRangeDownload(w, r, rc, node, path)
		return
	}
	st, res, err := s.nodeOp(r.Context(), node, rc.user.Username, "files.download", map[string]string{"path": path}, 30*time.Second)
	s.audit(rc.user.Username, "files.download", node, outcome(err), path, rc.ip)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer st.Close()
	var meta struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	json.Unmarshal(res, &meta)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+unsafeName.ReplaceAllString(meta.Name, "_")+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	stop := context.AfterFunc(r.Context(), func() { st.Close() })
	defer stop()
	io.Copy(w, io.LimitReader(st, meta.Size))
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	node, path := r.PathValue("id"), r.URL.Query().Get("path")
	if !s.can(rc.user, node, protocol.CapFiles) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	if r.ContentLength <= 0 || r.ContentLength > 4<<30 {
		writeErr(w, 400, "Content-Length required (max 4 GiB)")
		return
	}
	st, _, err := s.nodeOp(r.Context(), node, rc.user.Username, "files.upload", map[string]any{"path": path, "overwrite": r.URL.Query().Get("overwrite") == "1"}, 30*time.Second)
	if err != nil {
		s.audit(rc.user.Username, "files.upload", node, outcome(err), path, rc.ip)
		writeErr(w, 502, err.Error())
		return
	}
	defer st.Close()
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], uint64(r.ContentLength))
	st.Write(hdr[:])
	n, err := io.Copy(st, io.LimitReader(r.Body, r.ContentLength))
	if err == nil && n != r.ContentLength {
		err = errors.New("short upload")
	}
	var resp protocol.OpResponse
	if err == nil {
		st.SetReadDeadline(time.Now().Add(2 * time.Minute))
		if err = frame.ReadJSON(st, &resp, 4096); err == nil && !resp.OK {
			err = errors.New(resp.Error)
		}
	}
	s.audit(rc.user.Username, "files.upload", node, outcome(err), fmt.Sprintf("%s (%d bytes)", path, n), rc.ip)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "bytes": n})
}

// ---- bulk execution

func (s *Server) handleBulk(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Nodes      []string `json:"nodes"`
		Command    string   `json:"command"`
		TimeoutSec int      `json:"timeout_sec"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Nodes) == 0 || len(req.Nodes) > 500 || strings.TrimSpace(req.Command) == "" {
		writeErr(w, 400, "select nodes and enter a command")
		return
	}
	for _, n := range req.Nodes {
		if !s.can(rc.user, n, protocol.CapTerminal) {
			writeErr(w, 403, "insufficient permissions for node "+n)
			return
		}
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	writeJSON(w, 200, s.runEverywhere(r.Context(), req.Nodes, rc.user.Username, req.Command, req.TimeoutSec, rc.ip))
}

type execResult struct {
	Node       string `json:"node"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

func (s *Server) runEverywhere(ctx context.Context, nodes []string, actor, cmd string, timeout int, ip string) []execResult {
	out := make([]execResult, len(nodes))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, n := range nodes {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b, _ := json.Marshal(map[string]any{"command": cmd, "timeout_sec": timeout})
			args := json.RawMessage(b)
			_, res, err := s.nodeOp(ctx, n, actor, "exec.run", args, opTimeout("exec.run", args))
			r := execResult{Node: n}
			if err != nil {
				r.Error, r.ExitCode = err.Error(), -1
			} else {
				json.Unmarshal(res, &r)
			}
			out[i] = r
			s.audit(actor, "exec.run", n, outcome(err), fmt.Sprintf("exit=%d cmd=%s", r.ExitCode, truncate(cmd, 300)), ip)
		}(i, n)
	}
	wg.Wait()
	return out
}

// handleUpdateAgents installs the latest signed release on every online
// device the caller administers whose agent is older. One re-authentication
// covers the batch (TOTP codes are single-use); each device still verifies
// the release signature itself and rolls back if the new agent fails.
func (s *Server) handleUpdateAgents(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Version string `json:"version"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	s.latestMu.Lock()
	latest := s.latest
	s.latestMu.Unlock()
	if latest == "" || req.Version != latest {
		writeErr(w, 409, "the requested version is not the latest known release")
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	nodes, err := s.Store.ListNodes()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	want := strings.TrimPrefix(latest, "v")
	type res struct {
		Node     string `json:"node"`
		Hostname string `json:"hostname"`
		From     string `json:"from"`
		Result   string `json:"result"`
	}
	var mu sync.Mutex
	out := []res{}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, n := range nodes {
		ac := s.hub.get(n.ID)
		if ac == nil || !s.can(rc.user, n.ID, protocol.CapAdmin) {
			continue
		}
		ac.mu.Lock()
		cur := ""
		if ac.hello != nil {
			cur = ac.hello.AgentVersion
		}
		ac.mu.Unlock()
		if strings.TrimPrefix(cur, "v") == want {
			continue
		}
		wg.Add(1)
		go func(id, host, cur string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			args, _ := json.Marshal(map[string]string{"version": latest})
			_, _, err := s.nodeOp(r.Context(), id, rc.user.Username, "agent.update", args, opTimeout("agent.update", args))
			s.audit(rc.user.Username, "op", id, outcome(err), "agent.update "+latest+" (fleet)", rc.ip)
			result := "updated"
			if err != nil {
				result = "failed: " + truncate(err.Error(), 200)
			}
			mu.Lock()
			out = append(out, res{id, host, cur, result})
			mu.Unlock()
		}(n.ID, n.Hostname, cur)
	}
	wg.Wait()
	writeJSON(w, 200, out)
}
