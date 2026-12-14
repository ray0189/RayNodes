package aidiag

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	for _, s := range []string{
		"login failed password=hunter2secret", "Authorization: Bearer abcdefghijkl123", "key sk-ant-api03-AAAAAAAAAAAAAAAAAAAA",
		"url postgres://app:s3cretpw@db:5432/x", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
		"tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijklmn", "AKIAIOSFODNN7EXAMPLE", `api_key: "zzzzyyyyxxxx"`,
	} {
		out := Redact(s)
		for _, secret := range []string{"hunter2secret", "abcdefghijkl123", "AAAAAAAAAAAAAAAAAAAA", "s3cretpw", "\nabc\n", "eyJzdWIiOiIxMjM0In0", "AKIAIOSFODNN7EXAMPLE", "zzzzyyyyxxxx"} {
			if strings.Contains(out, secret) {
				t.Errorf("%q -> %q", s, out)
			}
		}
	}
	if Redact("disk sda failed") != "disk sda failed" {
		t.Error("changed plain text")
	}
}

func TestCheckEnforcesCitations(t *testing.T) {
	ev := []Evidence{{ID: "E1"}, {ID: "E2"}}
	r, err := Check(`{"summary":{"text":"db down","evidence":["E1"]},"likely_causes":[{"text":"disk full","evidence":["E2","E9"]},{"text":"made up","evidence":["E7"]},{"text":"none","evidence":[]}],"proposed_actions":[{"text":"check df","evidence":["E2"]}],"unknowns":["why"]}`, ev)
	if err != nil || len(r.Causes) != 1 || r.Causes[0].Evidence[0] != "E2" || len(r.Causes[0].Evidence) != 1 || r.Dropped != 2 || len(r.Proposals) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Check(`{"summary":{"text":"x","evidence":["E5"]},"likely_causes":[],"proposed_actions":[],"unknowns":[]}`, ev); err == nil {
		t.Fatal("uncited summary accepted")
	}
	if _, err := Check(`not json`, ev); err == nil {
		t.Fatal("accepted")
	}
}

func TestBuilderCaps(t *testing.T) {
	var b Builder
	for i := 0; i < 500; i++ {
		b.Add("log", strings.Repeat("x", 5000))
	}
	if n := len(b.Items()); n == 0 || n > maxEvidence || b.size > maxBytes {
		t.Fatal(n, b.size)
	}
}
