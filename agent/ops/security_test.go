package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSSHLine(t *testing.T) {
	cases := []struct {
		msg, result, user, from, method string
	}{
		{"Accepted publickey for deploy from 203.0.113.7 port 50122 ssh2: ED25519 SHA256:abc", "accepted", "deploy", "203.0.113.7", "publickey"},
		{"Failed password for root from 198.51.100.2 port 4242 ssh2", "failed", "root", "198.51.100.2", "password"},
		{"Failed password for invalid user admin from 2001:db8::5 port 22 ssh2", "invalid_user", "admin", "2001:db8::5", "password"},
		{"Invalid user oracle from 192.0.2.44 port 5555", "invalid_user", "oracle", "192.0.2.44", ""},
	}
	for _, c := range cases {
		e, ok := ParseSSHLine(c.msg, 1)
		if !ok || e.Result != c.result || e.User != c.user || e.From != c.from || e.Method != c.method {
			t.Errorf("%q → %+v %v", c.msg, e, ok)
		}
	}
	for _, junk := range []string{"Connection closed by 1.2.3.4 port 22", "Accepted password for x from not-an-ip port 1", "Server listening on 0.0.0.0 port 22."} {
		if _, ok := ParseSSHLine(junk, 1); ok {
			t.Errorf("parsed %q", junk)
		}
	}
}

func TestScanFIM(t *testing.T) {
	root := t.TempDir()
	w := func(p, s string, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(s), mode)
	}
	w("/etc/passwd", "root:x:0:0::/root:/bin/bash\n", 0o644)
	w("/etc/sudoers.d/90-ops", "ops ALL=(ALL) ALL\n", 0o440)
	w("/home/ann/.ssh/authorized_keys", "ssh-ed25519 AAAA ann\n", 0o600)
	w("/opt/app/config.yml", "secret: hunter2\n", 0o600)
	os.Symlink("/etc/passwd", filepath.Join(root, "/etc/hosts"))
	old := fimRoot
	fimRoot = root
	defer func() { fimRoot = old }()
	fs, err := scanFIM(context.Background(), Policy{FIMPaths: []string{"/opt/app/*.yml", "relative/x", "/etc/../tmp"}}.fimPatterns())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]FileState{}
	for _, f := range fs {
		got[f.Path] = f
	}
	for _, p := range []string{"/etc/passwd", "/etc/sudoers.d/90-ops", "/home/ann/.ssh/authorized_keys", "/opt/app/config.yml", "/etc/hosts"} {
		if got[p].SHA256 == "" {
			t.Errorf("missing %s: %+v", p, fs)
		}
	}
	if len(fs) != 5 {
		t.Fatalf("unexpected files: %+v", fs)
	}
	if got["/etc/sudoers.d/90-ops"].Mode != "-r--r-----" || !strings.HasPrefix(got["/etc/hosts"].Mode, "L") {
		t.Fatalf("modes: %+v", got)
	}
	b, _ := os.ReadFile(filepath.Join(root, "/opt/app/config.yml"))
	for _, f := range fs {
		if strings.Contains(f.SHA256+f.Path+f.Mode, string(b)) || strings.Contains(f.SHA256, "hunter2") {
			t.Fatal("file content leaked")
		}
	}
}
