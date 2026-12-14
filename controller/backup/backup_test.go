package backup

import (
	"archive/tar"
	"bytes"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

const pass = "correct horse battery"

func mkData(t *testing.T) string {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "ca.crt"), []byte("CERT"), 0o600)
	os.WriteFile(filepath.Join(d, "ca.key"), []byte("PRIVATE KEY MATERIAL"), 0o600)
	os.WriteFile(filepath.Join(d, "secret.key"), []byte("0123456789abcdef0123456789abcdef"), 0o600)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(d, "raynodes.db")+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`CREATE TABLE nodes(id TEXT); INSERT INTO nodes VALUES('n1'),('n2'); PRAGMA user_version=11`)
	db.Exec(`INSERT INTO nodes VALUES('n3')`) // still in the WAL
	t.Cleanup(func() { db.Close() })
	return d
}

func TestRoundTrip(t *testing.T) {
	src := mkData(t)
	var buf bytes.Buffer
	m, err := Create(src, &buf, pass, "v0.8.0")
	if err != nil {
		t.Fatal(err)
	}
	if m.SchemaVer != 11 || len(m.Files) != 4 {
		t.Fatalf("%+v", m)
	}
	if bytes.Contains(buf.Bytes(), []byte("PRIVATE KEY MATERIAL")) {
		t.Fatal("backup not encrypted")
	}
	if _, err := Create(src, io.Discard, "short", ""); err == nil {
		t.Fatal("weak passphrase accepted")
	}
	dst := filepath.Join(t.TempDir(), "new")
	if _, err := Restore(bytes.NewReader(buf.Bytes()), dst, "wrong passphrase!!", false); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if _, err := Restore(bytes.NewReader(buf.Bytes()), dst, pass, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "ca.key")); string(b) != "PRIVATE KEY MATERIAL" {
		t.Fatal("ca.key")
	}
	if fi, _ := os.Stat(filepath.Join(dst, "ca.key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(dst, "raynodes.db"))
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&n)
	db.Close()
	if n != 3 {
		t.Fatalf("restored %d nodes (WAL contents lost?)", n)
	}
	// Refuses a non-empty directory without force.
	if _, err := Restore(bytes.NewReader(buf.Bytes()), dst, pass, false); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("overwrote: %v", err)
	}
	os.WriteFile(filepath.Join(dst, "raynodes.db-wal"), []byte("stale"), 0o600)
	if _, err := Restore(bytes.NewReader(buf.Bytes()), dst, pass, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "raynodes.db-wal")); err == nil {
		t.Fatal("stale WAL left beside restored database")
	}
	// Tampering is detected (age authenticates every chunk).
	bad := append([]byte(nil), buf.Bytes()...)
	bad[len(bad)-20] ^= 1
	if _, err := Restore(bytes.NewReader(bad), filepath.Join(t.TempDir(), "x"), pass, false); err == nil {
		t.Fatal("tampered backup accepted")
	}
}

// A validly encrypted archive with hostile entries is rejected before
// anything reaches the data directory.
func TestRejectsHostileArchive(t *testing.T) {
	for _, h := range []tar.Header{
		{Name: "../evil", Typeflag: tar.TypeReg, Size: 1},
		{Name: "ca.key", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"},
		{Name: "authorized_keys", Typeflag: tar.TypeReg, Size: 1},
	} {
		var buf bytes.Buffer
		r, _ := age.NewScryptRecipient(pass)
		w, _ := age.Encrypt(&buf, r)
		tw := tar.NewWriter(w)
		tw.WriteHeader(&h)
		if h.Size > 0 {
			tw.Write([]byte("x"))
		}
		tw.Close()
		w.Close()
		dst := filepath.Join(t.TempDir(), "d")
		if _, err := Restore(&buf, dst, pass, false); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
			t.Errorf("%s: %v", h.Name, err)
		}
		if ents, _ := os.ReadDir(dst); len(ents) != 0 {
			t.Errorf("%s: wrote %v", h.Name, ents)
		}
	}
}
