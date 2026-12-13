package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"

	"github.com/raynodes/raynodes/security/identity"
)

// Secrets stored in the database (e.g. the Cloudflare API token) are sealed
// with AES-256-GCM under a key kept in a separate 0600 file, so a copied
// database or backup alone does not reveal them.

func (s *Server) secretKey() ([]byte, error) {
	p := filepath.Join(s.cfg.DataDir, "secret.key")
	if b, err := os.ReadFile(p); err == nil {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("secret.key must not be accessible by group or others")
		}
		if len(b) != 32 {
			return nil, errors.New("secret.key is corrupt")
		}
		return b, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, identity.WriteFileAtomic(p, k, 0o600)
}

func (s *Server) seal(plain, purpose string) (string, error) {
	k, err := s.secretKey()
	if err != nil {
		return "", err
	}
	blk, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(blk)
	n := make([]byte, g.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(g.Seal(n, n, []byte(plain), []byte(purpose))), nil
}

func (s *Server) unseal(sealed, purpose string) (string, error) {
	k, err := s.secretKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	blk, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(blk)
	if len(raw) < g.NonceSize() {
		return "", errors.New("sealed value too short")
	}
	p, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], []byte(purpose))
	return string(p), err
}
