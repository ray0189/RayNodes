// Package auth provides Argon2id password hashing and rate limiting.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are Argon2id parameters. Defaults follow the OWASP minimum
// recommendation (m=19 MiB, t=2, p=1) to fit small VPSes.
type Params struct {
	Memory  uint32
	Time    uint32
	Threads uint8
}

var DefaultParams = Params{Memory: 19 * 1024, Time: 2, Threads: 1}

const MinPasswordLen = 12

var ErrMismatch = errors.New("password mismatch")

func HashPassword(pw string, p Params) (string, error) {
	if len(pw) < MinPasswordLen {
		return "", fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, 32)
	b := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads, b.EncodeToString(salt), b.EncodeToString(h)), nil
}

func VerifyPassword(pw, encoded string) error {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return errors.New("unsupported hash")
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return err
	}
	if p.Memory > 1<<20 || p.Time > 16 || p.Threads == 0 {
		return errors.New("hash parameters out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != 32 {
		return errors.New("bad hash")
	}
	got := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, 32)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrMismatch
	}
	return nil
}

// DummyVerify burns comparable time for unknown usernames.
func DummyVerify(pw string) {
	_ = argon2.IDKey([]byte(pw), make([]byte, 16), DefaultParams.Time, DefaultParams.Memory, DefaultParams.Threads, 32)
}
