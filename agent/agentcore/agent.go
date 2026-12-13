// Package agentcore implements the RayNodes node agent: enrolment, the
// persistent end-to-end encrypted session and monitoring.
package agentcore

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
	"github.com/raynodes/raynodes/protocol/transport"
	"github.com/raynodes/raynodes/protocol/wsnet"
	"github.com/raynodes/raynodes/security/identity"
	"github.com/raynodes/raynodes/security/pki"
)

var Version = "dev"

type Policy = ops.Policy

type Config struct {
	ControllerURL   string        `json:"controller_url"`
	CAFingerprint   string        `json:"ca_fingerprint"`
	StateDir        string        `json:"state_dir"`
	MetricsInterval time.Duration `json:"-"`
	telemetry       *Telemetry
	// OfflineSampleEvery thins samples kept while disconnected (default 30 s).
	OfflineSampleEvery time.Duration `json:"-"`
	MetricsSeconds     int           `json:"metrics_interval_seconds"`
	BandwidthLimit     int           `json:"bandwidth_limit_bytes_per_sec"`
	Policy             Policy        `json:"policy"`
	// HelperSocket is the privileged helper's unix socket. Empty runs
	// operations in-process (development and tests only).
	HelperSocket string       `json:"helper_socket,omitempty"`
	Logger       *slog.Logger `json:"-"`
	// Hostname overrides os.Hostname (tests).
	Hostname string `json:"-"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) defaults() {
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.MetricsInterval == 0 {
		c.MetricsInterval = time.Duration(c.MetricsSeconds) * time.Second
	}
	if c.MetricsInterval < 2*time.Second {
		c.MetricsInterval = 5 * time.Second
	}
	if c.StateDir == "" {
		c.StateDir = "/var/lib/raynodes"
	}
}

func (c *Config) path(n string) string { return filepath.Join(c.StateDir, n) }

func (c *Config) hostname() string {
	if c.Hostname != "" {
		return c.Hostname
	}
	h, _ := os.Hostname()
	return h
}

// Enrolled reports whether this node already holds an identity.
func Enrolled(c *Config) bool {
	_, err := os.Stat(c.path("node.crt"))
	return err == nil
}

// CodeInfo is shown to the operator while waiting for approval.
type CodeInfo struct {
	Code            string
	ExpiresAt       time.Time
	NodeFingerprint string
}

var ErrDenied = errors.New("enrolment denied by administrator")
var ErrExpired = errors.New("pairing code expired")

// Enrol performs the trust bootstrap: pinned-CA inner TLS, proof of key
// possession bound to the TLS session, then waits for admin approval.
// Enrol enrols this node. With token == "" an administrator approves the
// displayed pairing code; with a pre-authorised install-command token the
// controller approves immediately. Either way the token or code is only
// exchanged inside the pinned inner TLS session.
func Enrol(ctx context.Context, c *Config, token string, onCode func(CodeInfo)) (string, error) {
	c.defaults()
	if identity.NormalizeFingerprint(c.CAFingerprint) == "" {
		return "", errors.New("controller CA fingerprint is required")
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return "", err
	}
	key, err := identity.Generate()
	if err != nil {
		return "", err
	}
	pub := key.Public().(ed25519.PublicKey)
	fp, _ := identity.Fingerprint(pub)

	u, err := wsnet.EndpointURL(c.ControllerURL, protocol.EnrolPath)
	if err != nil {
		return "", err
	}
	raw, err := wsnet.Dial(ctx, u)
	if err != nil {
		return "", fmt.Errorf("controller unreachable: %w", err)
	}
	defer raw.Close()
	tc := tls.Client(raw, transport.ClientConfig(c.CAFingerprint, nil))
	hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		return "", fmt.Errorf("secure session failed: %w", err)
	}
	cs := tc.ConnectionState()
	caCert := cs.PeerCertificates[len(cs.PeerCertificates)-1]
	exp, err := cs.ExportKeyingMaterial(protocol.EnrolExporter, nil, 32)
	if err != nil {
		return "", err
	}
	host := c.hostname()
	req := protocol.EnrolRequest{Hostname: host, PublicKey: pub, OS: runtime.GOOS, Arch: runtime.GOARCH, AgentVersion: Version,
		Signature: ed25519.Sign(key, protocol.EnrolSignedMessage(exp, host, pub)), Token: token}
	err = frame.WriteJSON(tc, req)
	req.Token = ""
	if err != nil {
		return "", err
	}
	if token == "" {
		var code protocol.EnrolCode
		tc.SetReadDeadline(time.Now().Add(20 * time.Second))
		if err := frame.ReadJSON(tc, &code, protocol.MaxControlFrame); err != nil {
			return "", fmt.Errorf("enrolment rejected: %w", err)
		}
		onCode(CodeInfo{Code: code.Code, ExpiresAt: code.ExpiresAt, NodeFingerprint: fp})
		tc.SetReadDeadline(time.Now().Add(time.Until(code.ExpiresAt) + 30*time.Second))
	} else {
		tc.SetReadDeadline(time.Now().Add(30 * time.Second))
	}
	stop := context.AfterFunc(ctx, func() { tc.Close() })
	defer stop()
	var res protocol.EnrolResult
	if err := frame.ReadJSON(tc, &res, protocol.MaxControlFrame); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("enrolment session ended: %w", err)
	}
	switch res.Status {
	case "approved":
	case "expired":
		return "", ErrExpired
	default:
		return "", ErrDenied
	}
	cert, err := pki.ParseCertPEM([]byte(res.CertPEM))
	if err != nil {
		return "", err
	}
	if cp, ok := cert.PublicKey.(ed25519.PublicKey); !ok || !cp.Equal(pub) || cert.Subject.CommonName != res.NodeID {
		return "", errors.New("issued certificate does not match this node")
	}
	if err := transport.VerifyLeaf(cert, caCert, "", x509.ExtKeyUsageClientAuth, time.Now()); err != nil {
		return "", fmt.Errorf("issued certificate invalid: %w", err)
	}
	if err := identity.SavePrivateKey(c.path("node.key"), key); err != nil {
		return "", err
	}
	if err := identity.WriteFileAtomic(c.path("ca.crt"), pki.EncodeCertPEM(caCert), 0o644); err != nil {
		return "", err
	}
	if err := identity.WriteFileAtomic(c.path("node.crt"), []byte(res.CertPEM), 0o644); err != nil {
		return "", err
	}
	return res.NodeID, nil
}

func (c *Config) loadIdentity() (*tls.Certificate, error) {
	key, err := identity.LoadPrivateKey(c.path("node.key"))
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(c.path("node.crt"))
	if err != nil {
		return nil, err
	}
	cert, err := pki.ParseCertPEM(b)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}, nil
}

// Backoff returns an exponential delay with jitter in [d/2, d].
func Backoff(attempt int, base, max time.Duration) time.Duration {
	d := base << min(attempt, 20)
	if d > max || d <= 0 {
		d = max
	}
	return d/2 + rand.N(d/2+1)
}

// Run keeps a session to the controller alive until ctx is cancelled,
// reconnecting with exponential backoff and jitter.
func Run(ctx context.Context, c *Config) error {
	c.defaults()
	// The detailed collectors read Linux /proc and /sys. On other systems
	// (development builds) the portable legacy stream is used instead.
	if runtime.GOOS == "linux" {
		tel := NewTelemetry(c)
		go tel.Run(ctx)
		c.telemetry = tel
	}
	attempt := 0
	for {
		start := time.Now()
		err := runSession(ctx, c)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(start) > time.Minute {
			attempt = 0
		}
		d := Backoff(attempt, time.Second, time.Minute)
		attempt++
		c.Logger.Warn("controller session ended; reconnecting", "err", err, "in", d.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
}

func runSession(ctx context.Context, c *Config) error {
	cert, err := c.loadIdentity()
	if err != nil {
		return fmt.Errorf("load identity: %w", err)
	}
	u, err := wsnet.EndpointURL(c.ControllerURL, protocol.ConnectPath)
	if err != nil {
		return err
	}
	raw, err := wsnet.Dial(ctx, u)
	if err != nil {
		return err
	}
	tc := tls.Client(wsnet.RateLimit(raw, c.BandwidthLimit), transport.ClientConfig(c.CAFingerprint, cert))
	hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		raw.Close()
		return fmt.Errorf("handshake: %w", err)
	}
	sess, err := yamux.Client(tc, protocol.YamuxConfig())
	if err != nil {
		tc.Close()
		return err
	}
	defer sess.Close()
	stop := context.AfterFunc(ctx, func() { sess.Close() })
	defer stop()
	c.Logger.Info("connected to controller", "node", cert.Leaf.Subject.CommonName)
	ca, err := c.loadCA()
	if err != nil {
		return err
	}
	ns := &nodeSession{c: c, sess: sess, cert: cert, ca: ca, listeners: map[string]net.Listener{}}
	defer ns.closeListeners()

	if err := sendHello(sess, c); err != nil {
		return err
	}
	go func() {
		if c.telemetry == nil {
			metricsLoop(sess, c)
			return
		}
		if err := c.telemetry.Send(sess); errors.Is(err, errNoAck) {
			c.Logger.Info("controller does not support metrics2; using legacy metrics")
			metricsLoop(sess, c)
		}
	}()
	if c.Policy.CollectLogs && runtime.GOOS == "linux" {
		go func() {
			// Retry within the session (e.g. journalctl restarted); stop
			// when the controller does not support log collection.
			for !sess.IsClosed() {
				err := shipLogs(ctx, sess, c)
				if err != nil && strings.Contains(err.Error(), "not acknowledged") {
					c.Logger.Info("log collection paused for this session", "err", err)
					return
				}
				if err != nil && !sess.IsClosed() {
					c.Logger.Warn("log collection interrupted; retrying in 10 s", "err", err)
				}
				select {
				case <-sess.CloseChan():
					return
				case <-time.After(10 * time.Second):
				}
			}
		}()
	}
	if time.Until(cert.Leaf.NotAfter) < pki.RenewBefore {
		go func() {
			if err := renew(sess, c, cert); err != nil {
				c.Logger.Error("certificate renewal failed", "err", err)
			}
		}()
	}
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return err
		}
		go ns.handleControllerStream(st)
	}
}

func capabilities(p Policy) []string { return p.Caps() }

func sendHello(sess *yamux.Session, c *Config) error {
	st, err := sess.OpenStream()
	if err != nil {
		return err
	}
	defer st.Close()
	h := hostInfo()
	h.AgentVersion, h.Capabilities = Version, capabilities(c.Policy)
	if c.Hostname != "" {
		h.Hostname = c.Hostname
	}
	if err := frame.WriteJSON(st, protocol.StreamHeader{Type: protocol.StreamHello}); err != nil {
		return err
	}
	return frame.WriteJSON(st, h)
}

func metricsLoop(sess *yamux.Session, c *Config) {
	st, err := sess.OpenStream()
	if err != nil {
		return
	}
	defer st.Close()
	if frame.WriteJSON(st, protocol.StreamHeader{Type: protocol.StreamMetrics}) != nil {
		return
	}
	col := newCollector()
	t := time.NewTicker(c.MetricsInterval)
	defer t.Stop()
	for {
		m := col.collect()
		if err := frame.WriteJSON(st, m); err != nil {
			return
		}
		select {
		case <-sess.CloseChan():
			return
		case <-t.C:
		}
	}
}

func renew(sess *yamux.Session, c *Config, cur *tls.Certificate) error {
	st, err := sess.OpenStream()
	if err != nil {
		return err
	}
	defer st.Close()
	if err := frame.WriteJSON(st, protocol.StreamHeader{Type: protocol.StreamRenew}); err != nil {
		return err
	}
	var r protocol.RenewResponse
	st.SetReadDeadline(time.Now().Add(30 * time.Second))
	if err := frame.ReadJSON(st, &r, protocol.MaxControlFrame); err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	nc, err := pki.ParseCertPEM([]byte(r.CertPEM))
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(c.path("ca.crt"))
	if err != nil {
		return err
	}
	ca, err := pki.ParseCertPEM(caPEM)
	if err != nil {
		return err
	}
	np, ok := nc.PublicKey.(ed25519.PublicKey)
	if !ok || !np.Equal(cur.PrivateKey.(ed25519.PrivateKey).Public()) || nc.Subject.CommonName != cur.Leaf.Subject.CommonName {
		return errors.New("renewed certificate does not match node identity")
	}
	if err := transport.VerifyLeaf(nc, ca, "", x509.ExtKeyUsageClientAuth, time.Now()); err != nil {
		return err
	}
	return identity.WriteFileAtomic(c.path("node.crt"), []byte(r.CertPEM), 0o644)
}
