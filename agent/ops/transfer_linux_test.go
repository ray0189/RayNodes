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
