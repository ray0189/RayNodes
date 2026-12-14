package ops

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func fdPath(fd int) (string, error) { return os.Readlink("/proc/self/fd/" + strconv.Itoa(fd)) }

func (e *Executor) openChecked(real string, flag int, perm os.FileMode) (*os.File, error) {
	dir, base := filepath.Dir(real), filepath.Base(real)
	dfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer syscall.Close(dfd)
	got, err := fdPath(dfd)
	if err != nil || got != dir || !e.inRoots(filepath.Join(got, base)) {
		return nil, errors.New("path changed while opening (symbolic link race?)")
	}
	fd, err := syscall.Openat(dfd, base, flag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: real, Err: err}
	}
	return os.NewFile(uintptr(fd), real), nil
}
