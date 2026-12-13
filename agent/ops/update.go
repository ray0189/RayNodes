package ops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var versionRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

func init() { rpcs["agent.update"] = agentUpdate }

// VerifyRelease checks an Ed25519 signature (openssl pkeyutl -rawin) over
// SHA256SUMS and returns the expected hash for name.
func VerifyRelease(pubPEM string, sums, sig []byte, name string) (string, error) {
	blk, _ := pem.Decode([]byte(pubPEM))
	if blk == nil {
		return "", errors.New("no release public key embedded; refusing to update")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return "", err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("release key is not Ed25519")
	}
	if !ed25519.Verify(pub, sums, sig) {
		return "", errors.New("release signature verification FAILED")
	}
	for _, l := range strings.Split(string(sums), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[1] == name && len(f[0]) == 64 {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("%s not listed in signed SHA256SUMS", name)
}

func fetch(ctx context.Context, u string, max int64) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if int64(len(b)) > max {
		return nil, errors.New("download too large")
	}
	return b, err
}

func agentUpdate(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if !e.Privileged || runtime.GOOS != "linux" {
		return nil, errors.New("self-update is only available via raynodes-helper on Linux")
	}
	var a struct{ Version string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if !versionRE.MatchString(a.Version) || e.ReleaseRepo == "" {
		return nil, errors.New("invalid version or no release repository configured")
	}
	base := "https://github.com/" + e.ReleaseRepo + "/releases/download/" + a.Version + "/"
	name := "raynodes-agent-linux-" + runtime.GOARCH
	sums, err := fetch(ctx, base+"SHA256SUMS", 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := fetch(ctx, base+"SHA256SUMS.sig", 1024)
	if err != nil {
		return nil, err
	}
	want, err := VerifyRelease(e.ReleasePubKey, sums, sig, name)
	if err != nil {
		return nil, err
	}
	bin, err := fetch(ctx, base+name, 200<<20)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(bin)
	if hex.EncodeToString(got[:]) != want {
		return nil, errors.New("binary checksum mismatch")
	}
	const dst = "/usr/local/bin/raynodes-agent"
	if cur, err := os.ReadFile(dst); err == nil {
		if err := os.WriteFile(dst+".prev", cur, 0o755); err != nil {
			return nil, err
		}
	}
	if _, err := writeAtomic(dst, bytes.NewReader(bin), int64(len(bin))); err != nil {
		return nil, err
	}
	os.Chmod(dst, 0o755)
	go func() {
		time.Sleep(2 * time.Second)
		exec.Command("systemctl", "restart", "raynodes-agent", "raynodes-helper").Run()
	}()
	return map[string]string{"installed": a.Version}, nil
}
