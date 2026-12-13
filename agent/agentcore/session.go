package agentcore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
	"github.com/raynodes/raynodes/protocol/transport"
	"github.com/raynodes/raynodes/security/pki"
)

type nodeSession struct {
	c    *Config
	sess *yamux.Session
	cert *tls.Certificate
	ca   *x509.Certificate

	mu        sync.Mutex
	listeners map[string]net.Listener
}

func (c *Config) loadCA() (*x509.Certificate, error) {
	b, err := os.ReadFile(c.path("ca.crt"))
	if err != nil {
		return nil, err
	}
	return pki.ParseCertPEM(b)
}

func (c *Config) executor() *ops.Executor {
	return &ops.Executor{Policy: c.Policy, Log: c.Logger}
}

func reply(conn net.Conn, res any, err error) {
	r := protocol.OpResponse{OK: err == nil}
	if err != nil {
		r.Error = err.Error()
	} else if res != nil {
		r.Result, _ = json.Marshal(res)
	}
	frame.WriteJSON(conn, r)
}

// handleControllerStream enforces node policy on every controller request
// before anything executes, then relays to the privileged helper.
func (ns *nodeSession) handleControllerStream(st net.Conn) {
	st.SetReadDeadline(time.Now().Add(15 * time.Second))
	var h protocol.StreamHeader
	if err := frame.ReadJSON(st, &h, 4096); err != nil || h.Type != protocol.StreamOp {
		frame.WriteJSON(st, protocol.StreamError{Error: "unsupported stream"})
		st.Close()
		return
	}
	var req protocol.OpRequest
	if err := frame.ReadJSON(st, &req, protocol.MaxControlFrame); err != nil {
		st.Close()
		return
	}
	st.SetReadDeadline(time.Time{})
	ex := ns.c.executor()
	if spec, err := ex.Check(req.Op); err != nil || spec.Internal {
		if err == nil {
			err = errors.New("operation is internal to the node")
		}
		ns.c.Logger.Warn("refused controller request", "op", req.Op, "actor", req.Actor, "err", err)
		reply(st, nil, err)
		st.Close()
		return
	}
	switch req.Op {
	case "fwd.config":
		defer st.Close()
		reply(st, nil, ns.fwdConfig(req.Args))
		return
	case "fwd.dial":
		ns.fwdDial(st, req)
		return
	case "net.probe", "net.trace":
		// Probes need no privilege: run in the unprivileged agent, not the helper.
		ex.ServeRequest(st, req)
		return
	}
	if ns.c.HelperSocket == "" {
		ex.ServeRequest(st, req)
		return
	}
	hc, err := net.DialTimeout("unix", ns.c.HelperSocket, 5*time.Second)
	if err != nil {
		reply(st, nil, errors.New("privileged helper unavailable"))
		st.Close()
		return
	}
	if err := frame.WriteJSON(hc, req); err != nil {
		hc.Close()
		st.Close()
		return
	}
	pipe(st, hc)
}

func pipe(a, b net.Conn) {
	var once sync.Once
	closeBoth := func() { once.Do(func() { a.Close(); b.Close() }) }
	go func() { io.Copy(a, b); closeBoth() }()
	io.Copy(b, a)
	closeBoth()
}

func (ns *nodeSession) closeListeners() {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	for id, l := range ns.listeners {
		l.Close()
		delete(ns.listeners, id)
	}
}

// fwdConfig reconciles loopback listeners for forwards whose source is us.
func (ns *nodeSession) fwdConfig(raw json.RawMessage) error {
	var a struct {
		Rules []protocol.ForwardRule `json:"rules"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	want := map[string]protocol.ForwardRule{}
	for _, r := range a.Rules {
		if r.ListenPort < 1024 || r.ListenPort > 65535 {
			continue
		}
		want[r.ID] = r
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	for id, l := range ns.listeners {
		if _, ok := want[id]; !ok {
			l.Close()
			delete(ns.listeners, id)
		}
	}
	var errs []error
	for id, r := range want {
		if _, ok := ns.listeners[id]; ok {
			continue
		}
		// Loopback only: forwards never expose services on the network.
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", r.ListenPort))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ns.listeners[id] = l
		go ns.acceptForward(l, r)
	}
	return errors.Join(errs...)
}

func (ns *nodeSession) acceptForward(l net.Listener, r protocol.ForwardRule) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go ns.forwardConn(c, r)
	}
}

func (ns *nodeSession) forwardConn(local net.Conn, r protocol.ForwardRule) {
	defer local.Close()
	st, err := ns.sess.OpenStream()
	if err != nil {
		return
	}
	defer st.Close()
	if frame.WriteJSON(st, protocol.StreamHeader{Type: protocol.StreamFwd}) != nil || frame.WriteJSON(st, protocol.FwdOpen{ForwardID: r.ID}) != nil {
		return
	}
	st.SetReadDeadline(time.Now().Add(30 * time.Second))
	var resp protocol.FwdOpenResp
	if err := frame.ReadJSON(st, &resp, 4096); err != nil || !resp.OK {
		ns.c.Logger.Warn("forward refused", "forward", r.ID, "err", resp.Error)
		return
	}
	st.SetReadDeadline(time.Time{})
	// End-to-end TLS with the destination node; the controller only relays.
	tc := tls.Client(st, transport.NodePeerConfig(ns.cert, ns.ca, resp.DstNode, false))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err = tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		ns.c.Logger.Warn("node-to-node handshake failed", "forward", r.ID, "err", err)
		return
	}
	pipe(local, tc)
}

func (ns *nodeSession) fwdDial(st net.Conn, req protocol.OpRequest) {
	defer st.Close()
	var a protocol.FwdDialArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		reply(st, nil, err)
		return
	}
	allowed := ops.TargetAllowed(ns.c.Policy.NetworkAllow, a.Target)
	if !allowed {
		reply(st, nil, fmt.Errorf("target %q is not in this node's network_allow policy", a.Target))
		return
	}
	target, err := net.DialTimeout("tcp", a.Target, 10*time.Second)
	if err != nil {
		reply(st, nil, err)
		return
	}
	defer target.Close()
	reply(st, nil, nil)
	tc := tls.Server(st, transport.NodePeerConfig(ns.cert, ns.ca, a.SrcNode, true))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err = tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		ns.c.Logger.Warn("node-to-node handshake failed", "forward", a.ForwardID, "err", err)
		return
	}
	ns.c.Logger.Info("forward opened", "forward", a.ForwardID, "from", a.SrcNode, "target", a.Target)
	pipe(tc, target)
}
