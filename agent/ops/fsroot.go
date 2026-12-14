package ops

// Every file operation runs through an os.Root opened at the policy file
// root that contains the target. os.Root (Go standard library) resolves
// each path component relative to an open directory and refuses any step,
// symbolic links included, that leaves it; on Linux it uses openat. A
// directory swapped for a symbolic link after a path was checked can
// therefore neither redirect a read nor create, rename or delete anything
// outside the roots.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// beforeOpen lets tests swap a path between the check and the open.
var beforeOpen func(string)

type rooted struct {
	*os.Root
	rel  string // path relative to the root ("." for the root itself)
	real string // canonical absolute path
	top  string // the policy root
}

// at resolves p and opens the policy root that contains it. followFinal
// false keeps a final symbolic link as the target itself (rename, delete).
// The caller must Close the result.
func (e *Executor) at(p string, followFinal bool) (*rooted, error) {
	if !filepath.IsAbs(p) {
		return nil, errors.New("absolute path required")
	}
	var real string
	var err error
	if followFinal {
		real, err = e.resolve(p)
	} else {
		var dir string
		clean := filepath.Clean(p)
		dir, err = e.resolve(filepath.Dir(clean))
		real = filepath.Join(dir, filepath.Base(clean))
	}
	if err != nil {
		return nil, err
	}
	top := ""
	for _, r := range e.roots() {
		if within(real, r) && len(r) > len(top) {
			top = r
		}
	}
	if top == "" {
		return nil, errOutside
	}
	rel, err := filepath.Rel(top, real)
	if err != nil {
		return nil, errOutside
	}
	if beforeOpen != nil {
		beforeOpen(real)
	}
	r, err := os.OpenRoot(top)
	if err != nil {
		return nil, err
	}
	return &rooted{Root: r, rel: rel, real: real, top: top}, nil
}

// openWithin opens a file inside the file roots.
func (e *Executor) openWithin(p string, flag int, perm os.FileMode) (*os.File, error) {
	r, err := e.at(p, true)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.OpenFile(r.rel, flag, perm)
}

func (e *Executor) inRoots(p string) bool {
	for _, r := range e.roots() {
		if within(p, r) {
			return true
		}
	}
	return false
}

// writeAtomicIn writes via a temporary file and rename inside the root,
// preserving an existing file's mode and owner.
func writeAtomicIn(r *rooted, src io.Reader, limit int64) (int64, error) {
	mode := fs.FileMode(0o644)
	uid, gid := -1, -1
	if fi, err := r.Lstat(r.rel); err == nil {
		if !fi.Mode().IsRegular() {
			return 0, errors.New("target is not a regular file")
		}
		mode = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	}
	b := make([]byte, 8)
	rand.Read(b)
	tmp := filepath.Join(filepath.Dir(r.rel), ".raynodes-"+hex.EncodeToString(b))
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	defer r.Remove(tmp)
	n, err := io.Copy(f, io.LimitReader(src, limit+1))
	if err == nil && n > limit {
		err = errors.New("file too large")
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil && uid >= 0 {
		_ = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	return n, r.Rename(tmp, r.rel)
}
