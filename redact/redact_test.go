package redact

import (
	"strings"
	"testing"
)

func TestRedacts(t *testing.T) {
	cases := map[string]string{
		`login password=hunter2 user=bob`:                      "hunter2",
		`{"password":"s3cr3t!","user":"x"}`:                    "s3cr3t!",
		`DB_PASSWORD: 'p@ss word'`:                             "p@ss word",
		`Authorization: Bearer abcdefghijklmnop`:               "abcdefghijklmnop",
		`curl -H "Authorization: Basic dXNlcjpwYXNz"`:          "dXNlcjpwYXNz",
		`connecting to postgres://app:Sup3rS3cret@db:5432/app`: "Sup3rS3cret",
		`token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`: "dozjgNry",
		`key AKIAIOSFODNN7EXAMPLE used`:                       "AKIAIOSFODNN7EXAMPLE",
		`ghp_abcdefghijklmnopqrstuvwxyz0123456789 pushed`:     "ghp_abcdef",
		`-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXk`: "b3BlbnNzaC1rZXk",
		`api_key=sk-abcdefghijklmnopqrstuvwxyz`:               "sk-abcdef",
		`enrol with RAY-ABCD-EFGH-JKLM`:                       "RAY-ABCD",
		`Set-Cookie: session_id=0123456789abcdef; Path=/`:     "0123456789abcdef",
	}
	for in, secret := range cases {
		out := String(in)
		if strings.Contains(out, secret) || !strings.Contains(out, Mask) {
			t.Errorf("not redacted:\n in: %s\nout: %s", in, out)
		}
	}
	// Ordinary lines are left alone.
	for _, s := range []string{
		"Started Daily apt download activities.",
		"nginx: GET /api/users?page=2 200 13ms",
		"sshd[123]: Accepted publickey for ops from 10.0.0.5 port 51234",
		"kernel: Out of memory: Killed process 4242 (java)",
	} {
		if String(s) != s {
			t.Errorf("changed harmless line: %q -> %q", s, String(s))
		}
	}
}

func TestTruncate(t *testing.T) {
	s := Truncate(strings.Repeat("é", 10), 5)
	if !strings.HasSuffix(s, "…") || strings.ContainsRune(s, '�') {
		t.Fatalf("%q", s)
	}
}
