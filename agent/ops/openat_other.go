//go:build !linux

package ops

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Elsewhere (development builds only; agents run on Linux) the parent is
// re-resolved after opening as a best-effort check.
func (e *Executor) openChecked(real string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(real, flag|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return nil, err
	}
	if d, err := filepath.EvalSymlinks(filepath.Dir(real)); err != nil || d != filepath.Dir(real) {
		f.Close()
		return nil, errors.New("path changed while opening (symbolic link race?)")
	}
	return f, nil
}
