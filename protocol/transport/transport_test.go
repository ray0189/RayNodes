package transport

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/x509"

	"github.com/raynodes/raynodes/security/identity"
	"github.com/raynodes/raynodes/security/pki"
)

func handshake(t *testing.T, scfg, ccfg *tls.Config) (error, error) {
	t.Helper()
	a, b := net.Pipe()
	srv, cli := tls.Server(a, scfg), tls.Client(b, ccfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake(); srv.Close() }()
	cerr := cli.Handshake()
	if cerr == nil {
		// complete TLS1.3 client auth by reading server close
		buf := make([]byte, 1)
		_, _ = cli.Read(buf)
	}
	cli.Close()
	select {
	case serr := <-errc:
		return serr, cerr
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	return nil, nil
}

func nodeCert(t *testing.T, ca *pki.CA, id string) *tls.Certificate {
	k, _ := identity.Generate()
	c, err := ca.IssueNode(k.Public().(ed25519.PublicKey), id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: k, Leaf: c}
}

func TestMutualTLSSucceeds(t *testing.T) {
	ca, _ := pki.NewCA()
	src := pki.NewServerCertSource(ca)
	var seen string
	s := ServerConfig(src, ca.Cert, true, func(c *x509.Certificate) error { seen = c.Subject.CommonName; return nil })
	serr, cerr := handshake(t, s, ClientConfig(ca.Fingerprint(), nodeCert(t, ca, "node1")))
	if serr != nil || cerr != nil || seen != "node1" {
		t.Fatalf("server=%v client=%v seen=%q", serr, cerr, seen)
	}
}

func TestWrongPinnedFingerprintFailsClosed(t *testing.T) {
	ca, _ := pki.NewCA()
	evil, _ := pki.NewCA()
	s := ServerConfig(pki.NewServerCertSource(evil), evil.Cert, false, nil)
	_, cerr := handshake(t, s, ClientConfig(ca.Fingerprint(), nil))
	if !errors.Is(cerr, ErrFingerprintMismatch) {
		t.Fatalf("expected fingerprint mismatch, got %v", cerr)
	}
}

func TestClientCertFromOtherCARejected(t *testing.T) {
	ca, _ := pki.NewCA()
	other, _ := pki.NewCA()
	s := ServerConfig(pki.NewServerCertSource(ca), ca.Cert, true, func(*x509.Certificate) error { return nil })
	serr, _ := handshake(t, s, ClientConfig(ca.Fingerprint(), nodeCert(t, other, "x")))
	if serr == nil {
		t.Fatal("server accepted a certificate from a foreign CA")
	}
}

func TestMissingClientCertRejected(t *testing.T) {
	ca, _ := pki.NewCA()
	s := ServerConfig(pki.NewServerCertSource(ca), ca.Cert, true, func(*x509.Certificate) error { return nil })
	serr, _ := handshake(t, s, ClientConfig(ca.Fingerprint(), nil))
	if serr == nil {
		t.Fatal("server accepted a connection without client certificate")
	}
}

func TestVerifyNodeHookRejects(t *testing.T) {
	ca, _ := pki.NewCA()
	s := ServerConfig(pki.NewServerCertSource(ca), ca.Cert, true, func(*x509.Certificate) error { return errors.New("revoked") })
	serr, _ := handshake(t, s, ClientConfig(ca.Fingerprint(), nodeCert(t, ca, "n")))
	if serr == nil {
		t.Fatal("revoked node accepted")
	}
}

func TestTLS12Refused(t *testing.T) {
	ca, _ := pki.NewCA()
	s := ServerConfig(pki.NewServerCertSource(ca), ca.Cert, false, nil)
	c := ClientConfig(ca.Fingerprint(), nil)
	c.MaxVersion = tls.VersionTLS12
	c.MinVersion = tls.VersionTLS12
	serr, cerr := handshake(t, s, c)
	if serr == nil && cerr == nil {
		t.Fatal("TLS 1.2 handshake succeeded")
	}
}

func TestNoALPNRefused(t *testing.T) {
	ca, _ := pki.NewCA()
	s := ServerConfig(pki.NewServerCertSource(ca), ca.Cert, false, nil)
	c := ClientConfig(ca.Fingerprint(), nil)
	c.NextProtos = []string{"raynodes/0"}
	serr, cerr := handshake(t, s, c)
	if serr == nil && cerr == nil {
		t.Fatal("mismatched protocol version accepted")
	}
}
