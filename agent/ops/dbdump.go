package ops

// Database dumps before a backup. Each dump runs inside the database's
// container with the container's own credentials (no database password
// leaves the device or passes through the controller), is written to
// DumpDir/<tag>/ through a temporary file, and must end with the dump
// tool's completion marker. That directory is added to the backup's paths.
// A failed or truncated dump fails the backup.

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"

	"github.com/raynodes/raynodes/protocol"
)

var (
	DumpDir     = "/var/backups/raynodes-dumps"
	containerRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	dbUserRE    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
)

type DBDump struct {
	Engine    string `json:"engine"` // postgres | mysql (MySQL or MariaDB)
	Container string `json:"container"`
	User      string `json:"user,omitempty"` // postgres role (default postgres)
}

func (d *DBDump) Validate() error {
	if d.Engine != "postgres" && d.Engine != "mysql" {
		return errors.New("database engine must be postgres or mysql")
	}
	if !containerRE.MatchString(d.Container) {
		return fmt.Errorf("invalid container name %q", d.Container)
	}
	if d.User != "" && (d.Engine != "postgres" || !dbUserRE.MatchString(d.User)) {
		return errors.New("a user can only be set for postgres (letters, digits, _)")
	}
	return nil
}

func (d *DBDump) argv() ([]string, []byte) {
	switch d.Engine {
	case "postgres":
		u := d.User
		if u == "" {
			u = "postgres"
		}
		return []string{"exec", d.Container, "pg_dumpall", "-U", u, "--clean", "--if-exists"}, []byte("-- PostgreSQL database cluster dump complete")
	default:
		// Fixed script; uses the container's own root password variable.
		script := `D=mysqldump; command -v mariadb-dump >/dev/null 2>&1 && D=mariadb-dump; ` +
			`exec "$D" --all-databases --single-transaction --routines --events --triggers -uroot -p"${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}"`
		return []string{"exec", d.Container, "sh", "-c", script}, []byte("-- Dump completed")
	}
}

// tailWriter keeps the last n bytes written.
type tailWriter struct {
	b []byte
	n int
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.n {
		t.b = t.b[len(t.b)-t.n:]
	}
	return len(p), nil
}

var dockerCmd = "docker"

// runDumps writes every dump and returns the directory to back up.
func runDumps(ctx context.Context, tag string, dumps []DBDump, progress func(string)) (string, error) {
	if tag == "" {
		tag = "default"
	}
	dir := filepath.Join(DumpDir, tag)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	os.Chmod(DumpDir, 0o700)
	for _, d := range dumps {
		progress(fmt.Sprintf("dumping %s database in %s", d.Engine, d.Container))
		args, marker := d.argv()
		final := filepath.Join(dir, d.Container+"-"+d.Engine+".sql.gz")
		tmp := final + ".tmp"
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return "", err
		}
		zw := gzip.NewWriter(f)
		tail := &tailWriter{n: 4096}
		var errb bytes.Buffer
		cmd := exec.CommandContext(ctx, dockerCmd, args...)
		cmd.Env = baseEnv()
		cmd.Stdout = io.MultiWriter(zw, tail)
		cmd.Stderr = &limitedBuf{b: &errb, n: 16 << 10}
		runErr := cmd.Run()
		zerr := zw.Close()
		ferr := f.Close()
		if runErr != nil || zerr != nil || ferr != nil || !bytes.Contains(tail.b, marker) {
			os.Remove(tmp)
			msg := clip200(string(bytes.TrimSpace(errb.Bytes())))
			if runErr == nil && msg == "" {
				msg = "the dump did not finish (completion marker missing)"
			}
			return "", fmt.Errorf("%s dump of %s failed: %s", d.Engine, d.Container, msg)
		}
		if err := os.Rename(tmp, final); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// Dumps run `docker exec`, which is root-equivalent: the node must allow
// Docker as well as backups.
func dumpsAllowed(e *Executor, a *BackupArgs) error {
	if len(a.Dumps) > 0 && !e.Policy.Allows(protocol.CapDocker) {
		return errors.New("database dumps run docker exec and need allow_docker in node policy")
	}
	return nil
}
