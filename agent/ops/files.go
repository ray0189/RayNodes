package ops

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

const (
	maxEdit   = 2 << 20
	maxUpload = 4 << 30
)

func init() {
	rpcs["files.list"] = filesList
	rpcs["files.read"] = filesRead
	rpcs["files.write"] = filesWrite
	rpcs["files.mkdir"] = filesMkdir
	rpcs["files.rename"] = filesRename
	rpcs["files.delete"] = filesDelete
	streams["files.download"] = filesDownload
	streams["files.upload"] = filesUpload
}

var errOutside = errors.New("path is outside the file roots allowed by node policy")

func (e *Executor) roots() []string {
	var out []string
	for _, r := range e.Policy.FileRoots {
		if !filepath.IsAbs(r) {
			continue
		}
		if rr, err := filepath.EvalSymlinks(r); err == nil {
			out = append(out, filepath.Clean(rr))
		}
	}
	return out
}

func within(p, root string) bool {
	return root == "/" || p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}

// resolve canonicalises p (following symlinks) and checks it against roots.
// For paths that don't exist yet, the parent directory is resolved.
func (e *Executor) resolve(p string) (string, error) {
	if !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
		return "", errors.New("absolute path required")
	}
	p = filepath.Clean(p)
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		dir, derr := filepath.EvalSymlinks(filepath.Dir(p))
		if derr != nil {
			return "", derr
		}
		real = filepath.Join(dir, filepath.Base(p))
	}
	for _, r := range e.roots() {
		if within(real, r) {
			return real, nil
		}
	}
	return "", errOutside
}

func (e *Executor) isRoot(p string) bool {
	for _, r := range e.roots() {
		if p == r {
			return true
		}
	}
	return p == "/"
}

type entry struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mtime"`
	Dir     bool      `json:"dir"`
	Link    bool      `json:"link"`
	UID     uint32    `json:"uid"`
	GID     uint32    `json:"gid"`
}

func toEntry(name string, fi fs.FileInfo) entry {
	en := entry{Name: name, Size: fi.Size(), Mode: fi.Mode().String(), ModTime: fi.ModTime(), Dir: fi.IsDir(), Link: fi.Mode()&fs.ModeSymlink != 0}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		en.UID, en.GID = st.Uid, st.Gid
	}
	return en
}

type pathArg struct {
	Path string `json:"path"`
}

func filesList(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a pathArg
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Path == "" {
		return map[string]any{"path": "", "roots": e.roots(), "entries": []entry{}}, nil
	}
	r, err := e.at(a.Path, true)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	p := r.real
	d, err := r.Open(r.rel)
	if err != nil {
		return nil, err
	}
	des, err := d.ReadDir(10001)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	out := make([]entry, 0, len(des))
	for i, d := range des {
		if i >= 10000 {
			break
		}
		fi, err := d.Info()
		if err != nil {
			continue
		}
		out = append(out, toEntry(d.Name(), fi))
	}
	return map[string]any{"path": p, "roots": e.roots(), "entries": out}, nil
}

func filesRead(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a pathArg
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	f, err := e.openWithin(a.Path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p := f.Name()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxEdit {
		return nil, errors.New("not a regular file under 2 MiB; use download")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxEdit+1))
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(b) {
		return nil, errors.New("binary file; use download")
	}
	return map[string]any{"path": p, "content": string(b), "mtime": fi.ModTime()}, nil
}

// writeAtomic writes via temp file + rename, preserving mode and owner.
func writeAtomic(p string, r io.Reader, limit int64) (int64, error) {
	mode := fs.FileMode(0o644)
	uid, gid := -1, -1
	if fi, err := os.Lstat(p); err == nil {
		if !fi.Mode().IsRegular() {
			return 0, errors.New("target is not a regular file")
		}
		mode = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".raynodes-*")
	if err != nil {
		return 0, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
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
	return n, os.Rename(tmp, p)
}

func filesWrite(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	r, err := e.at(a.Path, true)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	n, err := writeAtomicIn(r, strings.NewReader(a.Content), maxEdit)
	return map[string]any{"path": r.real, "bytes": n}, err
}

func filesMkdir(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a pathArg
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	r, err := e.at(a.Path, false)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return map[string]string{"path": r.real}, r.Mkdir(r.rel, 0o755)
}

func filesRename(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct{ From, To string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	// Do not follow a final symlink on the source: rename the link itself.
	from, err := e.at(a.From, false)
	if err != nil {
		return nil, err
	}
	defer from.Close()
	to, err := e.at(a.To, false)
	if err != nil {
		return nil, err
	}
	defer to.Close()
	if from.rel == "." || e.isRoot(from.real) {
		return nil, errors.New("refusing to rename a file root")
	}
	if from.top != to.top {
		return nil, errors.New("moving between file roots is not supported; copy instead")
	}
	if _, err := from.Lstat(to.rel); err == nil {
		return nil, errors.New("destination exists")
	}
	return map[string]string{"path": to.real}, from.Rename(from.rel, to.rel)
}

func filesDelete(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		Path      string `json:"path"`
		Recursive bool   `json:"recursive"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	r, err := e.at(a.Path, false)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if r.rel == "." || e.isRoot(r.real) {
		return nil, errors.New("refusing to delete a file root")
	}
	if a.Recursive {
		return map[string]bool{"ok": true}, r.RemoveAll(r.rel)
	}
	return map[string]bool{"ok": true}, r.Remove(r.rel)
}

func filesDownload(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	var a pathArg
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	f, err := e.openWithin(a.Path, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	p := f.Name()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	return map[string]any{"name": filepath.Base(p), "size": fi.Size()}, func(conn net.Conn) error {
		defer f.Close()
		_, err := io.Copy(conn, io.LimitReader(f, fi.Size()))
		return err
	}, nil
}

// files.upload: after OK, the peer sends an 8-byte big-endian size and then
// exactly that many bytes. A final OpResponse reports the result.
func filesUpload(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	var a struct {
		Path      string `json:"path"`
		Overwrite bool   `json:"overwrite"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	r, err := e.at(a.Path, true)
	if err != nil {
		return nil, nil, err
	}
	if _, err := r.Lstat(r.rel); err == nil && !a.Overwrite {
		r.Close()
		return nil, nil, errors.New("file exists")
	}
	return nil, func(conn net.Conn) error {
		defer r.Close()
		var hdr [8]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return err
		}
		size := int64(binary.BigEndian.Uint64(hdr[:]))
		if size < 0 || size > maxUpload {
			return frame.WriteJSON(conn, protocol.OpResponse{Error: "upload too large"})
		}
		n, err := writeAtomicIn(r, io.LimitReader(conn, size), size)
		if err == nil && n != size {
			err = fmt.Errorf("short upload: %d of %d bytes", n, size)
		}
		res := protocol.OpResponse{OK: err == nil}
		if err != nil {
			res.Error = err.Error()
		}
		return frame.WriteJSON(conn, res)
	}, nil
}
