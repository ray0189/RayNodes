// Package pki implements the controller's private certificate authority.
//
// The CA is an offline-style Ed25519 root held only by the controller. It issues
// short-lived inner-TLS server certificates for the controller and client
// certificates for approved nodes. Nodes pin the CA by its SPKI fingerprint.
package pki

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/raynodes/raynodes/security/identity"
)

// ControllerServerName is the fixed DNS SAN of the controller's inner TLS
// certificate. It is independent of the public hostname, which Cloudflare owns.
const ControllerServerName = "controller.raynodes.internal"

// NodeCertValidity is the lifetime of node client certificates.
const NodeCertValidity = 90 * 24 * time.Hour

// RenewBefore is how long before expiry a node renews its certificate.
const RenewBefore = 30 * 24 * time.Hour

type CA struct {
	Cert *x509.Certificate
	Key  ed25519.PrivateKey
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// NewCA creates a fresh self-signed Ed25519 root.
func NewCA() (*CA, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "RayNodes Controller CA", Organization: []string{"RayNodes"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: priv}, nil
}

// LoadOrCreateCA loads ca.crt/ca.key from dir, creating them on first run.
func LoadOrCreateCA(dir string) (*CA, error) {
	crtPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		ca, err := NewCA()
		if err != nil {
			return nil, err
		}
		if err := identity.SavePrivateKey(keyPath, ca.Key); err != nil {
			return nil, err
		}
		if err := identity.WriteFileAtomic(crtPath, EncodeCertPEM(ca.Cert), 0o644); err != nil {
			return nil, err
		}
		return ca, nil
	}
	key, err := identity.LoadPrivateKey(keyPath)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(crtPath)
	if err != nil {
		return nil, err
	}
	cert, err := ParseCertPEM(b)
	if err != nil {
		return nil, err
	}
	if !cert.PublicKey.(ed25519.PublicKey).Equal(key.Public()) {
		return nil, errors.New("CA certificate does not match CA key")
	}
	return &CA{Cert: cert, Key: key}, nil
}

// Fingerprint is the value nodes pin during enrolment.
func (ca *CA) Fingerprint() string {
	fp, _ := identity.Fingerprint(ca.Cert.PublicKey)
	return fp
}

func (ca *CA) sign(tmpl *x509.Certificate, pub crypto.PublicKey) (*x509.Certificate, error) {
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber = serial
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// IssueNode issues a client certificate binding nodeID to the node's public key.
func (ca *CA) IssueNode(pub ed25519.PublicKey, nodeID string, now time.Time) (*x509.Certificate, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid node public key")
	}
	return ca.sign(&x509.Certificate{
		Subject:     pkix.Name{CommonName: nodeID, Organization: []string{"RayNodes Node"}},
		NotBefore:   now.Add(-time.Minute),
		NotAfter:    now.Add(NodeCertValidity),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}, pub)
}

// ServerCertSource hands out the controller's inner-TLS certificate, rotating
// a fresh ephemeral key/cert before expiry.
type ServerCertSource struct {
	ca   *CA
	mu   sync.Mutex
	cert *tls.Certificate
}

func NewServerCertSource(ca *CA) *ServerCertSource { return &ServerCertSource{ca: ca} }

func (s *ServerCertSource) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cert != nil && time.Until(s.cert.Leaf.NotAfter) > 7*24*time.Hour {
		return s.cert, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf, err := s.ca.sign(&x509.Certificate{
		Subject:     pkix.Name{CommonName: ControllerServerName},
		DNSNames:    []string{ControllerServerName},
		NotBefore:   now.Add(-time.Minute),
		NotAfter:    now.Add(30 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, pub)
	if err != nil {
		return nil, err
	}
	s.cert = &tls.Certificate{Certificate: [][]byte{leaf.Raw, s.ca.Cert.Raw}, PrivateKey: priv, Leaf: leaf}
	return s.cert, nil
}

func EncodeCertPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}
