package ops

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Compose editor. The file to read or write is chosen only from the
// project's own compose labels; the caller names a project, never a path.
// Writes are validated with `docker compose config` before they replace the
// original, which is kept as a timestamped backup.

const maxCompose = 512 << 10

func init() {
	rpcs["docker.compose.read"] = composeRead
	rpcs["docker.compose.write"] = composeWrite
}

// composeValidate is replaced in tests (no Docker there).
var composeValidate = func(ctx context.Context, project, dir, file string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "compose", "-p", project, "--project-directory", dir, "-f", file, "config", "-q")
	cmd.Dir, cmd.Env = dir, baseEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		return fmt.Errorf("compose file is invalid: %s", strings.ReplaceAll(msg, file, "<file>"))
	}
	return nil
}

// stacksFn allows tests to supply projects without Docker.
var stacksFn = func(ctx context.Context, e *Executor) (map[string]*stack, error) { return e.stacks(ctx) }

func composeFile(ctx context.Context, e *Executor, project, file string) (*stack, string, error) {
	if !projectRE.MatchString(project) {
		return nil, "", errors.New("invalid project")
	}
	m, err := stacksFn(ctx, e)
	if err != nil {
		return nil, "", err
	}
	s := m[project]
	if s == nil || s.WorkingDir == "" || len(s.Files) == 0 {
		return nil, "", errors.New("unknown compose project or no compose file recorded")
	}
	f := s.Files[0]
	if file != "" {
		f = ""
		for _, x := range s.Files {
			if x == file {
				f = x
			}
		}
		if f == "" {
			return nil, "", errors.New("file is not part of this project")
		}
	}
	if !filepath.IsAbs(f) || filepath.Clean(f) != f {
		return nil, "", errors.New("compose file path is not absolute")
	}
	ext := strings.ToLower(filepath.Ext(f))
	if ext != ".yml" && ext != ".yaml" {
		return nil, "", errors.New("only .yml/.yaml compose files can be edited")
	}
	fi, err := os.Lstat(f)
	if err != nil {
		return nil, "", err
	}
	if !fi.Mode().IsRegular() {
		return nil, "", errors.New("compose file is not a regular file (symlinks are not edited)")
	}
	if fi.Size() > maxCompose {
		return nil, "", errors.New("compose file too large")
	}
	return s, f, nil
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func composeRead(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct{ Project, File string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	s, f, err := composeFile(ctx, e, a.Project, a.File)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	return map[string]any{"project": s.Name, "file": f, "files": s.Files, "content": string(b), "sha256": digest(b)}, nil
}

func composeWrite(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		Project string `json:"project"`
		File    string `json:"file"`
		Content string `json:"content"`
		SHA256  string `json:"sha256"` // of the version the editor loaded
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Content) > maxCompose || strings.ContainsRune(a.Content, 0) {
		return nil, errors.New("content too large or not text")
	}
	s, f, err := composeFile(ctx, e, a.Project, a.File)
	if err != nil {
		return nil, err
	}
	cur, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	if digest(cur) != a.SHA256 {
		return nil, errors.New("the file changed on the server since you opened it; reload and re-apply your edits")
	}
	fi, _ := os.Lstat(f)
	dir := filepath.Dir(f)
	rb := make([]byte, 6)
	rand.Read(rb)
	tmp := filepath.Join(dir, ".raynodes-edit-"+hex.EncodeToString(rb)+filepath.Ext(f))
	tf, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm())
	if err != nil {
		return nil, err
	}
	cleanup := func() { os.Remove(tmp) }
	if _, err = tf.WriteString(a.Content); err == nil {
		err = tf.Sync()
	}
	tf.Close()
	if err != nil {
		cleanup()
		return nil, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(tmp, int(st.Uid), int(st.Gid))
	}
	if err := composeValidate(ctx, s.Name, s.WorkingDir, tmp); err != nil {
		cleanup()
		return nil, err
	}
	backup := f + ".raynodes-bak-" + time.Now().UTC().Format("20060102T150405Z")
	if err := os.WriteFile(backup, cur, fi.Mode().Perm()); err != nil {
		cleanup()
		return nil, fmt.Errorf("could not write backup: %w", err)
	}
	if err := os.Rename(tmp, f); err != nil {
		cleanup()
		return nil, err
	}
	pruneBackups(f, 5)
	return map[string]any{"ok": true, "backup": backup, "sha256": digest([]byte(a.Content))}, nil
}

func pruneBackups(f string, keep int) {
	bs, _ := filepath.Glob(f + ".raynodes-bak-*")
	sort.Strings(bs)
	for len(bs) > keep {
		os.Remove(bs[0])
		bs = bs[1:]
	}
}
