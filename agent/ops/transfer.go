package ops

// Resumable, verified transfers. A file is written to a partial file next
// to its destination (".<name>.rnpart-<id>") in ranges that must continue
// exactly where the partial file ends, so an interrupted transfer resumes
// from the last byte that reached disk. Each range carries its SHA-256 and
// is checked before it is written; commit checks the whole file's size and
// SHA-256 and then renames it into place.
//
// Every open is checked after the fact: the descriptor's real path (from
// /proc/self/fd) must still be inside the node's file roots, which defeats
// symlinks swapped in between path resolution and open.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"

	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

const (
	MaxRange      = 16 << 20
	maxTransfer   = 1 << 40 // 1 TiB
	partPrefix    = "."
	partInfix     = ".rnpart-"
	maxHashFileGB = 1 << 40
)

var transferIDRE = regexp.MustCompile(`^[a-z0-9]{8,40}$`)

func init() {
	rpcs["files.hash"] = filesHash
	rpcs["files.part"] = filesPart
	rpcs["files.commit"] = filesCommit
	rpcs["files.abort"] = filesAbort
	streams["files.read_range"] = filesReadRange
	streams["files.write_range"] = filesWriteRange
}

// openWithin opens a path inside the file roots. On Linux the parent
// directory is opened first and its descriptor's real path (from
// /proc/self/fd) checked against the roots; the file is then opened relative
// to that descriptor without following symbolic links. A directory swapped
// for a symbolic link after the path was checked therefore can't redirect a
// read, or create a file, outside the roots.
func (e *Executor) openWithin(p string, flag int, perm os.FileMode) (*os.File, error) {
	real, err := e.resolve(p)
	if err != nil {
		return nil, err
	}
	if beforeOpen != nil {
		beforeOpen(real)
	}
	return e.openChecked(real, flag, perm)
}

func (e *Executor) inRoots(p string) bool {
	for _, r := range e.roots() {
		if within(p, r) {
			return true
		}
	}
	return false
}

// beforeOpen lets tests swap a path between the check and the open.
var beforeOpen func(string)

func partPath(final, id string) string {
	return filepath.Join(filepath.Dir(final), partPrefix+filepath.Base(final)+partInfix+id)
}

type xferArgs struct {
	Path   string `json:"path"`
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
	// Overwrite replaces an existing destination file at commit.
	Overwrite bool `json:"overwrite"`
}

func (a *xferArgs) checkID() error {
	if !transferIDRE.MatchString(a.ID) {
		return errors.New("invalid transfer id")
	}
	return nil
}

type FileHash struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	MTime  int64  `json:"mtime"`
	Mode   uint32 `json:"mode"`
}

func filesHash(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a xferArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	f, err := e.openWithin(a.Path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx, f}); err != nil {
		return nil, err
	}
	return FileHash{Size: fi.Size(), SHA256: hex.EncodeToString(h.Sum(nil)), MTime: fi.ModTime().UnixNano(), Mode: uint32(fi.Mode().Perm())}, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// files.read_range: after OK, exactly the returned length in bytes follows.
func filesReadRange(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	var a xferArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Offset < 0 || a.Length <= 0 || a.Length > MaxRange {
		return nil, nil, errors.New("invalid range")
	}
	f, err := e.openWithin(a.Path, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	n := a.Length
	if a.Offset >= fi.Size() {
		n = 0
	} else if a.Offset+n > fi.Size() {
		n = fi.Size() - a.Offset
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, a.Offset); err != nil && !errors.Is(err, io.EOF) {
		f.Close()
		return nil, nil, err
	}
	f.Close()
	sum := sha256.Sum256(buf)
	return map[string]any{"length": n, "sha256": hex.EncodeToString(sum[:]), "size": fi.Size(), "mtime": fi.ModTime().UnixNano()}, func(conn net.Conn) error {
		_, err := conn.Write(buf)
		return err
	}, nil
}

// files.write_range: after OK the peer sends an 8-byte length and that many
// bytes; they are appended to the partial file only if the partial file is
// exactly Offset bytes long and the bytes match SHA256.
func filesWriteRange(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	var a xferArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := a.checkID(); err != nil {
		return nil, nil, err
	}
	if a.Offset < 0 || a.Length <= 0 || a.Length > MaxRange || a.Offset+a.Length > maxTransfer || len(a.SHA256) != 64 {
		return nil, nil, errors.New("invalid range")
	}
	final, err := e.resolve(a.Path)
	if err != nil {
		return nil, nil, err
	}
	part := partPath(final, a.ID)
	f, err := e.openWithin(part, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, errors.New("partial file is not a regular file")
	}
	if fi.Size() != a.Offset {
		f.Close()
		return map[string]int64{"size": fi.Size()}, nil, fmt.Errorf("offset mismatch: partial file has %d bytes", fi.Size())
	}
	return nil, func(conn net.Conn) error {
		defer f.Close()
		var hdr [8]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return err
		}
		if int64(binary.BigEndian.Uint64(hdr[:])) != a.Length {
			return frame.WriteJSON(conn, protocol.OpResponse{Error: "length mismatch"})
		}
		buf := make([]byte, a.Length)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
		sum := sha256.Sum256(buf)
		if hex.EncodeToString(sum[:]) != a.SHA256 {
			return frame.WriteJSON(conn, protocol.OpResponse{Error: "range checksum mismatch"})
		}
		if _, err := f.WriteAt(buf, a.Offset); err != nil {
			return frame.WriteJSON(conn, protocol.OpResponse{Error: err.Error()})
		}
		if err := f.Sync(); err != nil {
			return frame.WriteJSON(conn, protocol.OpResponse{Error: err.Error()})
		}
		res, _ := json.Marshal(map[string]int64{"size": a.Offset + a.Length})
		return frame.WriteJSON(conn, protocol.OpResponse{OK: true, Result: res})
	}, nil
}

// files.part reports how many bytes of a transfer already reached disk.
func filesPart(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a xferArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.checkID(); err != nil {
		return nil, err
	}
	final, err := e.resolve(a.Path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(partPath(final, a.ID))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]int64{"size": 0}, nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("partial file is not a regular file")
	}
	return map[string]int64{"size": fi.Size()}, nil
}

func filesCommit(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a xferArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.checkID(); err != nil {
		return nil, err
	}
	final, err := e.resolve(a.Path)
	if err != nil {
		return nil, err
	}
	part := partPath(final, a.ID)
	f, err := e.openWithin(part, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	fi, _ := f.Stat()
	h := sha256.New()
	_, err = io.Copy(h, &ctxReader{ctx, f})
	f.Close()
	if err != nil {
		return nil, err
	}
	got := hex.EncodeToString(h.Sum(nil))
	// SHA256 may be empty for browser uploads, whose ranges were each
	// checked on arrival; the size is always checked.
	if fi.Size() != a.Size || (a.SHA256 != "" && got != a.SHA256) {
		os.Remove(part)
		return nil, errors.New("verification failed: the received file does not match the source; the partial file was discarded")
	}
	if dfi, err := os.Lstat(final); err == nil {
		if !a.Overwrite {
			return nil, errors.New("destination exists")
		}
		if !dfi.Mode().IsRegular() {
			return nil, errors.New("destination exists and is not a regular file")
		}
	}
	if a.Mode != 0 {
		os.Chmod(part, os.FileMode(a.Mode)&0o777) // never setuid/setgid/sticky
	}
	if err := os.Rename(part, final); err != nil {
		return nil, err
	}
	if d, err := os.Open(filepath.Dir(final)); err == nil {
		d.Sync()
		d.Close()
	}
	return map[string]any{"path": final, "size": a.Size, "sha256": got}, nil
}

func filesAbort(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a xferArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.checkID(); err != nil {
		return nil, err
	}
	final, err := e.resolve(a.Path)
	if err != nil {
		return nil, err
	}
	err = os.Remove(partPath(final, a.ID))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}
