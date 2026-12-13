// Package transport builds the inner end-to-end TLS 1.3 layer that runs inside
// the WebSocket. Cloudflare terminates the outer HTTPS; it only ever sees this
// layer's ciphertext.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/raynodes/raynodes/security/identity"
	"github.com/raynodes/raynodes/security/pki"
)

// ALPN doubles as protocol version negotiation. A peer that does not speak a
// common version fails the handshake rather than falling back.
const ALPN = "raynodes/1"

var ErrFingerprintMismatch = errors.New("controller CA fingerprint does not match pinned fingerprint")

// ServerConfig returns the controller's inner TLS config. When requireClient
// is set, a node certificate issued by ca is mandatory and verifyNode is
// consulted (revocation, current serial) on every handshake.
func ServerConfig(src *pki.ServerCertSource, ca *x509.Certificate, requireClient bool, verifyNode func(*x509.Certificate) error) *tls.Config {
	cfg := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: src.GetCertificate,
		NextProtos:     []string{ALPN},
		ClientAuth:     tls.NoClientCert,
	}
	if requireClient {
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != ALPN {
			return errors.New("protocol version negotiation failed")
		}
		if requireClient {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("client certificate required")
			}
			return verifyNode(cs.PeerCertificates[0])
		}
		return nil
	}
	return cfg
}

// ClientConfig returns the node's inner TLS config. The controller is
// authenticated solely by the pinned CA fingerprint; the public WebPKI and the
// outer Cloudflare certificate are irrelevant to this decision.
func ClientConfig(pinnedCAFingerprint string, clientCert *tls.Certificate) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{ALPN},
		ServerName: pki.ControllerServerName,
		// Standard chain verification is replaced (not removed) by
		// VerifyPinnedServer in VerifyConnection, which always runs.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return VerifyPinnedServer(cs, pinnedCAFingerprint, time.Now())
		},
	}
	if clientCert != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return clientCert, nil }
	}
	return cfg
}

// VerifyPinnedServer verifies the controller chain against the pinned CA.
func VerifyPinnedServer(cs tls.ConnectionState, pinned string, now time.Time) error {
	if cs.Version != tls.VersionTLS13 {
		return errors.New("TLS 1.3 required")
	}
	if cs.NegotiatedProtocol != ALPN {
		return errors.New("protocol version negotiation failed")
	}
	certs := cs.PeerCertificates
	if len(certs) < 2 {
		return errors.New("controller did not present a CA chain")
	}
	ca := certs[len(certs)-1]
	fp, err := identity.Fingerprint(ca.PublicKey)
	if err != nil {
		return err
	}
	if !identity.FingerprintsEqual(fp, pinned) {
		return fmt.Errorf("%w (got %s)", ErrFingerprintMismatch, fp)
	}
	if !ca.IsCA || !ca.BasicConstraintsValid {
		return errors.New("pinned certificate is not a CA")
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("CA is not self-signed: %w", err)
	}
	return VerifyLeaf(certs[0], ca, pki.ControllerServerName, x509.ExtKeyUsageServerAuth, now)
}

// VerifyLeaf verifies leaf against a single trusted root.
func VerifyLeaf(leaf, ca *x509.Certificate, dns string, eku x509.ExtKeyUsage, now time.Time) error {
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: dns, KeyUsages: []x509.ExtKeyUsage{eku}, CurrentTime: now})
	return err
}

// FwdALPN identifies node-to-node sessions relayed by the controller.
const FwdALPN = "raynodes-fwd/1"

// NodePeerConfig builds node-to-node TLS: both sides present their node
// certificates, chains must lead to the pinned controller CA, and the peer's
// node ID must equal expectPeer. The controller relays only ciphertext.
func NodePeerConfig(own *tls.Certificate, ca *x509.Certificate, expectPeer string, server bool) *tls.Config {
	verify := func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != FwdALPN || len(cs.PeerCertificates) == 0 {
			return errors.New("node-to-node negotiation failed")
		}
		leaf := cs.PeerCertificates[0]
		eku := x509.ExtKeyUsageServerAuth
		if server {
			eku = x509.ExtKeyUsageClientAuth
		}
		if err := VerifyLeaf(leaf, ca, "", eku, time.Now()); err != nil {
			return err
		}
		if leaf.Subject.CommonName != expectPeer {
			return fmt.Errorf("peer is %q, expected %q", leaf.Subject.CommonName, expectPeer)
		}
		return nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{FwdALPN}, Certificates: []tls.Certificate{*own},
		InsecureSkipVerify: true, VerifyConnection: verify}
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert // chain verified in VerifyConnection
	} else {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return own, nil }
	}
	return cfg
}
