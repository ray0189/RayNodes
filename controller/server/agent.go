package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/raynodes/raynodes/controller/pairing"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
	"github.com/raynodes/raynodes/protocol/wsnet"
	"github.com/raynodes/raynodes/security/identity"
	"github.com/raynodes/raynodes/security/pki"
)

var randRead = rand.Read

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// verifyNodeCert runs inside every inner TLS handshake: the node must exist,
// be active, present its current (or immediately previous) certificate and
// the stored public key.
func (s *Server) verifyNodeCert(c *x509.Certificate) error {
	n, err := s.Store.GetNode(c.Subject.CommonName)
	if err != nil {
		return errors.New("unknown node")
	}
	if n.Status != "active" {
		return errors.New("node revoked")
	}
	serial := c.SerialNumber.String()
	if serial != n.CertSerial && (n.PrevCertSerial == "" || serial != n.PrevCertSerial) {
		return errors.New("certificate superseded or revoked")
	}
	pub, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(ed25519.PublicKey(n.PublicKey)) {
		return errors.New("certificate key mismatch")
	}
	return nil
}

func (s *Server) acceptAgentWS(w http.ResponseWriter, r *http.Request, lim string) (net.Conn, bool) {
	// Agents never send Origin; refusing it blocks browser-initiated sockets.
	if r.Header.Get("Origin") != "" {
		writeErr(w, 403, "forbidden")
		return nil, false
	}
	ip := s.clientIP(r)
	l := s.connectLim
	if lim == "enrol" {
		l = s.enrolLim
	}
	if !l.Hit(ip) {
		writeErr(w, 429, "rate limited")
		return nil, false
	}
	c, err := wsnet.Accept(w, r)
	if err != nil {
		return nil, false
	}
	return c, true
}

func (s *Server) handleEnrol(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.acceptAgentWS(w, r, "enrol")
	if !ok {
		return
	}
	defer raw.Close()
	ip := s.clientIP(r)
	tc := tls.Server(raw, s.enrolTLS)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return
	}
	cs := tc.ConnectionState()
	exp, err := cs.ExportKeyingMaterial(protocol.EnrolExporter, nil, 32)
	if err != nil {
		return
	}
	tc.SetReadDeadline(time.Now().Add(15 * time.Second))
	var req protocol.EnrolRequest
	if err := frame.ReadJSON(tc, &req, protocol.MaxControlFrame); err != nil {
		return
	}
	tc.SetReadDeadline(time.Time{})
	if len(req.PublicKey) != ed25519.PublicKeySize || !hostnameRE.MatchString(req.Hostname) ||
		len(req.OS) > 64 || len(req.Arch) > 32 || len(req.AgentVersion) > 64 ||
		!ed25519.Verify(req.PublicKey, protocol.EnrolSignedMessage(exp, req.Hostname, req.PublicKey), req.Signature) {
		s.audit("node", "enrol.request", req.Hostname, "failure", "invalid proof of possession", ip)
		return
	}
	fp, _ := identity.Fingerprint(ed25519.PublicKey(req.PublicKey))
	if req.Token != "" {
		s.enrolWithToken(tc, &req, fp, ip)
		return
	}
	p := &pairing.Pending{Hostname: req.Hostname, PublicKey: req.PublicKey, Fingerprint: fp, RemoteAddr: ip,
		OS: req.OS, Arch: req.Arch, AgentVersion: req.AgentVersion}
	code, err := s.pairing.Create(p)
	if err != nil {
		return
	}
	defer s.pairing.Remove(p)
	if err := frame.WriteJSON(tc, protocol.EnrolCode{Code: code, ExpiresAt: p.ExpiresAt}); err != nil {
		return
	}
	s.audit("node", "enrol.request", req.Hostname, "pending", "fingerprint="+fp, ip)

	closed := make(chan struct{})
	go func() { io.Copy(io.Discard, io.LimitReader(tc, 1024)); close(closed) }()
	timer := time.NewTimer(time.Until(p.ExpiresAt))
	defer timer.Stop()
	var res protocol.EnrolResult
	select {
	case d := <-p.Result:
		res.Status = "denied"
		if d.Approved {
			res = protocol.EnrolResult{Status: "approved", NodeID: d.NodeID, CertPEM: d.CertPEM}
		}
	case <-timer.C:
		res.Status = "expired"
	case <-closed:
		// The session that owns this code is gone; the code dies with it.
		s.pairing.Remove(p)
		select { // approval may have raced the disconnect
		case d := <-p.Result:
			if d.Approved {
				_ = s.Store.RevokeNode(d.NodeID, s.now())
				s.audit("system", "node.revoke", d.NodeID, "success", "enrolment session closed before delivery", ip)
			}
		default:
		}
		return
	}
	if err := frame.WriteJSON(tc, res); err != nil && res.Status == "approved" {
		_ = s.Store.RevokeNode(res.NodeID, s.now())
		s.audit("system", "node.revoke", res.NodeID, "success", "certificate delivery failed", ip)
	}
	tc.Close()
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.acceptAgentWS(w, r, "connect")
	if !ok {
		return
	}
	defer raw.Close()
	tc := tls.Server(raw, s.agentTLS)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		s.log.Debug("agent handshake failed", "err", err, "ip", s.clientIP(r))
		return
	}
	cs := tc.ConnectionState()
	nodeID := cs.PeerCertificates[0].Subject.CommonName
	sess, err := yamux.Server(tc, protocol.YamuxConfig())
	if err != nil {
		return
	}
	ac := &agentConn{nodeID: nodeID, sess: sess, since: s.now(), cipher: "TLS 1.3 " + tls.CipherSuiteName(cs.CipherSuite) + " · mTLS Ed25519"}
	s.hub.register(ac)
	defer s.hub.unregister(ac)
	// Close the revocation race: RevokeNode commits before hub.disconnect, so
	// a revocation that landed between the handshake check and register()
	// is caught here, and one after register() is caught by disconnect.
	if err := s.verifyNodeCert(cs.PeerCertificates[0]); err != nil {
		s.log.Info("node rejected after handshake", "node", nodeID, "err", err)
		return
	}
	_ = s.Store.UpdateNodeSeen(nodeID, s.now(), "", "", "", "")
	s.log.Info("node connected", "node", nodeID)
	go func() { time.Sleep(time.Second); s.pushForwards(nodeID) }()
	defer s.log.Info("node disconnected", "node", nodeID)

	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			if rtt, err := sess.Ping(); err == nil {
				ac.mu.Lock()
				ac.rtt = rtt
				ac.mu.Unlock()
			}
			select {
			case <-sess.CloseChan():
				return
			case <-t.C:
			}
		}
	}()
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go s.handleAgentStream(ac, st)
	}
}

func (s *Server) handleAgentStream(ac *agentConn, st *yamux.Stream) {
	defer st.Close()
	st.SetReadDeadline(time.Now().Add(15 * time.Second))
	var h protocol.StreamHeader
	if err := frame.ReadJSON(st, &h, 4096); err != nil {
		return
	}
	switch h.Type {
	case protocol.StreamHello:
		var hello protocol.Hello
		if err := frame.ReadJSON(st, &hello, protocol.MaxControlFrame); err != nil {
			return
		}
		ac.mu.Lock()
		ac.hello = &hello
		ac.mu.Unlock()
		_ = s.Store.UpdateNodeSeen(ac.nodeID, s.now(), hello.Platform, hello.Arch, hello.AgentVersion, hello.Hostname)
	case protocol.StreamMetrics:
		for {
			st.SetReadDeadline(time.Now().Add(10 * time.Minute))
			var m protocol.Metrics
			if err := frame.ReadJSON(st, &m, protocol.MaxControlFrame); err != nil {
				return
			}
			now := s.now()
			m.TS = now // never trust node clocks for history
			ac.mu.Lock()
			ac.metrics = &m
			store := now.Sub(ac.lastStore) >= 10*time.Second
			if store {
				ac.lastStore = now
			}
			ac.mu.Unlock()
			if store {
				b, _ := json.Marshal(m)
				_ = s.Store.InsertMetrics(ac.nodeID, now, string(b))
				_ = s.Store.UpdateNodeSeen(ac.nodeID, now, "", "", "", "")
			}
		}
	case protocol.StreamMetrics2:
		if s.cfg.LegacyMetricsOnly {
			return
		}
		s.handleMetrics2(ac, st)
	case protocol.StreamLogs:
		s.handleLogs(ac, st)
	case protocol.StreamFwd:
		st.SetReadDeadline(time.Time{})
		s.relayForward(ac, st)
	case protocol.StreamRenew:
		n, err := s.Store.GetNode(ac.nodeID)
		var resp protocol.RenewResponse
		switch {
		case err != nil || n.Status != "active":
			resp.Error = "node not active"
		case n.CertNotAfter.Sub(s.now()) > pki.RenewBefore:
			resp.Error = "renewal not due"
		default:
			c, err := s.CA.IssueNode(ed25519.PublicKey(n.PublicKey), n.ID, s.now())
			if err == nil {
				err = s.Store.RotateCert(n.ID, c.SerialNumber.String(), c.NotAfter)
			}
			if err != nil {
				resp.Error = "renewal failed"
			} else {
				resp.CertPEM = string(pki.EncodeCertPEM(c))
				s.audit("node", "node.cert_renew", n.ID, "success", "", "")
			}
		}
		_ = frame.WriteJSON(st, resp)
	default:
		_ = frame.WriteJSON(st, protocol.StreamError{Error: "unsupported stream type"})
	}
}
