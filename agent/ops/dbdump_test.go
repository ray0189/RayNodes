package ops

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDumpValidate(t *testing.T) {
	for _, d := range []DBDump{{Engine: "oracle", Container: "x"}, {Engine: "postgres", Container: "-rm"}, {Engine: "postgres", Container: "a;b"},
		{Engine: "mysql", Container: "db", User: "x"}, {Engine: "postgres", Container: "db", User: "a b"}} {
		if d.Validate() == nil {
			t.Errorf("accepted %+v", d)
		}
	}
	if (&DBDump{Engine: "postgres", Container: "app-db_1"}).Validate() != nil {
		t.Error("rejected valid")
	}
}

func fakeDocker(t *testing.T, script string) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	p := filepath.Join(t.TempDir(), "docker")
	os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755)
	dockerCmd = p
	DumpDir = t.TempDir()
	t.Cleanup(func() { dockerCmd = "docker"; DumpDir = "/var/backups/raynodes-dumps" })
}

func TestDumpRejectsTruncated(t *testing.T) {
	fakeDocker(t, "echo 'CREATE TABLE x;'\n")
	if _, err := runDumps(context.Background(), "t", []DBDump{{Engine: "postgres", Container: "db"}}, func(string) {}); err == nil || !strings.Contains(err.Error(), "completion marker") {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(DumpDir, "t", "*")); len(m) != 0 {
		t.Fatalf("left %v", m)
	}
	fakeDocker(t, "echo 'partial'; echo 'pg_dumpall: error: connection refused' >&2; exit 1\n")
	if _, err := runDumps(context.Background(), "t", []DBDump{{Engine: "postgres", Container: "db"}}, func(string) {}); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatal(err)
	}
	fakeDocker(t, "echo 'data'; echo '-- PostgreSQL database cluster dump complete'\n")
	dir, err := runDumps(context.Background(), "t", []DBDump{{Engine: "postgres", Container: "db"}}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "db-postgres.sql.gz"))
	if fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v", fi)
	}
}

// Real PostgreSQL and MariaDB containers (Docker-in-Docker only).
func TestDumpRealDatabases(t *testing.T) {
	if os.Getenv("RAYNODES_DOCKER_TESTS") != "1" {
		t.Skip("set RAYNODES_DOCKER_TESTS=1 inside a disposable Docker-in-Docker container")
	}
	DumpDir = t.TempDir()
	defer func() { DumpDir = "/var/backups/raynodes-dumps" }()
	run := func(a ...string) {
		if out, err := exec.Command("docker", a...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	run("run", "-d", "--name", "rnpg", "-e", "POSTGRES_PASSWORD=pw0123456789abcdef", "postgres:16-alpine")
	run("run", "-d", "--name", "rnmy", "-e", "MARIADB_ROOT_PASSWORD=pw0123456789abcdef", "mariadb:11")
	defer exec.Command("docker", "rm", "-f", "rnpg", "rnmy").Run()
	ok := func(a ...string) bool { return exec.Command("docker", a...).Run() == nil }
	deadline := time.Now().Add(3 * time.Minute)
	for !(ok("exec", "rnpg", "psql", "-U", "postgres", "-c", "CREATE TABLE IF NOT EXISTS marker(v text); INSERT INTO marker VALUES ('pg-marker-42')") &&
		ok("exec", "rnmy", "sh", "-c", `mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -e "CREATE DATABASE IF NOT EXISTS t; CREATE TABLE IF NOT EXISTS t.m(v text); INSERT INTO t.m VALUES ('my-marker-42')"`)) {
		if time.Now().After(deadline) {
			t.Fatal("databases did not start")
		}
		time.Sleep(2 * time.Second)
	}
	dir, err := runDumps(context.Background(), "plan-1", []DBDump{{Engine: "postgres", Container: "rnpg"}, {Engine: "mysql", Container: "rnmy"}}, func(s string) { t.Log(s) })
	if err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{"rnpg-postgres.sql.gz": "pg-marker-42", "rnmy-mysql.sql.gz": "my-marker-42"} {
		fh, err := os.Open(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		zr, _ := gzip.NewReader(fh)
		b, _ := io.ReadAll(zr)
		fh.Close()
		if !strings.Contains(string(b), want) {
			t.Fatalf("%s lacks %s (%d bytes)", f, want, len(b))
		}
		t.Logf("%s: %d bytes", f, len(b))
	}
}
func TestDumpNeedsDockerPolicy(t *testing.T) {
	a := &BackupArgs{Dumps: []DBDump{{Engine: "postgres", Container: "db"}}}
	if err := dumpsAllowed(&Executor{Policy: Policy{AllowBackup: true}}, a); err == nil {
		t.Fatal("dump allowed without allow_docker")
	}
	if err := dumpsAllowed(&Executor{Policy: Policy{AllowBackup: true, AllowDocker: true}}, a); err != nil {
		t.Fatal(err)
	}
}
