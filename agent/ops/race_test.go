package ops

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A directory swapped for a symlink to outside the roots after the path was
// checked must not be read or written.
func TestOpenWithinSymlinkRace(t *testing.T) {
	e, root := xex(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "f"), []byte("secret"), 0o600)
	os.Mkdir(filepath.Join(root, "d"), 0o755)
	os.WriteFile(filepath.Join(root, "d", "f"), []byte("ok"), 0o600)
	beforeOpen = func(string) {
		os.Rename(filepath.Join(root, "d"), filepath.Join(root, "d.old"))
		os.Symlink(outside, filepath.Join(root, "d"))
	}
	defer func() { beforeOpen = nil }()
	if _, err := filesHash(context.Background(), e, js(xferArgs{Path: filepath.Join(root, "d", "f")})); err == nil {
		t.Fatal("read through a swapped-in symlink")
	}
	os.Remove(filepath.Join(root, "d"))
	os.Rename(filepath.Join(root, "d.old"), filepath.Join(root, "d"))
	_, run, err := filesWriteRange(context.Background(), e, js(xferArgs{Path: filepath.Join(root, "d", "new"), ID: "abcdefgh1", Length: 1, SHA256: hexsum([]byte("x"))}))
	if err == nil || run != nil {
		t.Fatal("created a partial file through a swapped-in symlink")
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 1 {
		t.Fatalf("wrote outside the roots: %v", ents)
	}
}

// Every file operation refuses to act through a directory swapped for a
// symbolic link to outside the roots after the path was checked.
func TestFileOpsSymlinkRace(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		run  func(e *Executor, root string) error
	}{
		{"read", func(e *Executor, root string) error {
			_, err := filesRead(ctx, e, js(map[string]string{"path": root + "/d/f"}))
			return err
		}},
		{"list", func(e *Executor, root string) error {
			_, err := filesList(ctx, e, js(map[string]string{"path": root + "/d"}))
			return err
		}},
		{"write", func(e *Executor, root string) error {
			_, err := filesWrite(ctx, e, js(map[string]string{"path": root + "/d/f", "content": "pwned"}))
			return err
		}},
		{"mkdir", func(e *Executor, root string) error {
			_, err := filesMkdir(ctx, e, js(map[string]string{"path": root + "/d/new"}))
			return err
		}},
		{"rename", func(e *Executor, root string) error {
			_, err := filesRename(ctx, e, js(map[string]string{"From": root + "/d/f", "To": root + "/stolen"}))
			return err
		}},
		{"delete", func(e *Executor, root string) error {
			_, err := filesDelete(ctx, e, js(map[string]any{"path": root + "/d/f"}))
			return err
		}},
		{"download", func(e *Executor, root string) error {
			_, _, err := filesDownload(ctx, e, js(map[string]string{"path": root + "/d/f"}))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, root := xex(t)
			outside := t.TempDir()
			os.WriteFile(filepath.Join(outside, "f"), []byte("secret"), 0o600)
			os.Mkdir(filepath.Join(root, "d"), 0o755)
			os.WriteFile(filepath.Join(root, "d", "f"), []byte("ok"), 0o600)
			beforeOpen = func(string) {
				if _, err := os.Lstat(filepath.Join(root, "d.old")); err == nil {
					return
				}
				os.Rename(filepath.Join(root, "d"), filepath.Join(root, "d.old"))
				os.Symlink(outside, filepath.Join(root, "d"))
			}
			defer func() { beforeOpen = nil }()
			if err := tc.run(e, root); err == nil {
				t.Fatal("operation went through the swapped-in symlink")
			}
			ents, _ := os.ReadDir(outside)
			b, _ := os.ReadFile(filepath.Join(outside, "f"))
			if len(ents) != 1 || string(b) != "secret" {
				t.Fatalf("outside directory changed: %v %q", ents, b)
			}
		})
	}
}
