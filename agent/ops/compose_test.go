package ops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposeEditor(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "compose.yml")
	os.WriteFile(f, []byte("services:\n  web:\n    image: nginx\n"), 0o640)
	os.Symlink(f, filepath.Join(dir, "link.yml"))
	stacksFn = func(context.Context, *Executor) (map[string]*stack, error) {
		return map[string]*stack{
			"web":  {Name: "web", WorkingDir: dir, Files: []string{f}},
			"link": {Name: "link", WorkingDir: dir, Files: []string{filepath.Join(dir, "link.yml")}},
			"etc":  {Name: "etc", WorkingDir: "/etc", Files: []string{"/etc/passwd"}},
		}, nil
	}
	composeValidate = func(_ context.Context, _, _, file string) error {
		b, _ := os.ReadFile(file)
		if !strings.HasPrefix(string(b), "services:") {
			return errors.New("compose file is invalid")
		}
		return nil
	}
	defer func() {
		stacksFn = func(ctx context.Context, e *Executor) (map[string]*stack, error) { return e.stacks(ctx) }
	}()
	call := func(fn func(context.Context, *Executor, json.RawMessage) (any, error), a any) (map[string]any, error) {
		b, _ := json.Marshal(a)
		r, err := fn(t.Context(), nil, b)
		if err != nil {
			return nil, err
		}
		return r.(map[string]any), nil
	}
	r, err := call(composeRead, map[string]string{"project": "web"})
	if err != nil || !strings.Contains(r["content"].(string), "nginx") {
		t.Fatal(err, r)
	}
	sha := r["sha256"].(string)
	for _, p := range []string{"link", "etc", "nope", "../x"} {
		if _, err := call(composeRead, map[string]string{"project": p}); err == nil {
			t.Errorf("project %s readable", p)
		}
	}
	if _, err := call(composeRead, map[string]string{"project": "web", "file": "/etc/passwd"}); err == nil {
		t.Fatal("arbitrary file read")
	}
	if _, err := call(composeWrite, map[string]string{"project": "web", "content": "bogus", "sha256": sha}); err == nil {
		t.Fatal("invalid compose written")
	}
	if b, _ := os.ReadFile(f); !strings.Contains(string(b), "nginx") {
		t.Fatal("original changed after failed validation")
	}
	newC := "services:\n  web:\n    image: caddy\n"
	w, err := call(composeWrite, map[string]string{"project": "web", "content": newC, "sha256": sha})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(f); string(b) != newC {
		t.Fatal("not written")
	}
	if b, _ := os.ReadFile(w["backup"].(string)); !strings.Contains(string(b), "nginx") {
		t.Fatal("backup missing")
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed: %v", fi.Mode())
	}
	if _, err := call(composeWrite, map[string]string{"project": "web", "content": newC, "sha256": sha}); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal("stale write accepted", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".raynodes-edit-*")); len(left) != 0 {
		t.Fatal("temp files left behind")
	}
}
