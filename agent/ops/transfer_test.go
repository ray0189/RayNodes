package ops

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

func xex(t *testing.T) (*Executor, string) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	return &Executor{Policy: Policy{AllowFiles: true, FileRoots: []string{root}}}, root
}

func js(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func hexsum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// writeRange drives files.write_range like the controller does.
func writeRange(t *testing.T, e *Executor, a xferArgs, data []byte) (protocol.OpResponse, error) {
	a.Length = int64(len(data))
	if a.SHA256 == "" {
		a.SHA256 = hexsum(data)
	}
	_, run, err := filesWriteRange(context.Background(), e, js(a))
	if err != nil {
		return protocol.OpResponse{}, err
	}
	c1, c2 := net.Pipe()
	go run(c2)
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], uint64(len(data)))
	c1.Write(hdr[:])
	c1.Write(data)
	var resp protocol.OpResponse
	frame.ReadJSON(c1, &resp, frame.DefaultMax)
	c1.Close()
	return resp, nil
}

func TestChunkedTransferResumeVerify(t *testing.T) {
	e, root := xex(t)
	data := make([]byte, 3<<20+123)
	rand.Read(data)
	dst := filepath.Join(root, "out.bin")
	a := xferArgs{Path: dst, ID: "abcdef123456"}
	// First chunk.
	if r, err := writeRange(t, e, a, data[:1<<20]); err != nil || !r.OK {
		t.Fatalf("%v %+v", err, r)
	}
	// "Interruption": ask where to resume.
	p, _ := filesPart(context.Background(), e, js(a))
	if p.(map[string]int64)["size"] != 1<<20 {
		t.Fatalf("part %v", p)
	}
	// A range at the wrong offset is refused (no gaps, no overlaps).
	a.Offset = 2 << 20
	if _, err := writeRange(t, e, a, data[2<<20:3<<20]); err == nil || !strings.Contains(err.Error(), "offset mismatch") {
		t.Fatalf("gap accepted: %v", err)
	}
	// A corrupted range is refused.
	a.Offset = 1 << 20
	bad := append([]byte(nil), data[1<<20:2<<20]...)
	a.SHA256 = hexsum(data[1<<20 : 2<<20])
	bad[10] ^= 1
	if r, _ := writeRange(t, e, a, bad); r.OK || !strings.Contains(r.Error, "checksum") {
		t.Fatalf("corrupt range written: %+v", r)
	}
	a.SHA256 = ""
	for off := int64(1 << 20); off < int64(len(data)); off += 1 << 20 {
		end := min(off+1<<20, int64(len(data)))
		a.Offset = off
		if r, err := writeRange(t, e, a, data[off:end]); err != nil || !r.OK {
			t.Fatalf("at %d: %v %+v", off, err, r)
		}
	}
	// Commit with a wrong digest discards the partial file.
	wrong := a
	wrong.Size, wrong.SHA256 = int64(len(data)), strings.Repeat("0", 64)
	if _, err := filesCommit(context.Background(), e, js(wrong)); err == nil {
		t.Fatal("bad commit accepted")
	}
	if p, _ := filesPart(context.Background(), e, js(a)); p.(map[string]int64)["size"] != 0 {
		t.Fatal("partial kept after failed verification")
	}
	// Redo and commit properly.
	a.SHA256 = ""
	for off := int64(0); off < int64(len(data)); off += 1 << 20 {
		a.Offset = off
		writeRange(t, e, a, data[off:min(off+1<<20, int64(len(data)))])
	}
	a.Size, a.SHA256, a.Mode = int64(len(data)), hexsum(data), 0o4755
	if _, err := filesCommit(context.Background(), e, js(a)); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if hexsum(got) != hexsum(data) {
		t.Fatal("content differs")
	}
	if fi, _ := os.Stat(dst); fi.Mode()&os.ModeSetuid != 0 || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Existing destination needs overwrite.
	b := xferArgs{Path: dst, ID: "second12345"}
	writeRange(t, e, b, []byte("x"))
	b.Size, b.SHA256 = 1, hexsum([]byte("x"))
	if _, err := filesCommit(context.Background(), e, js(b)); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("overwrote: %v", err)
	}
	// Hash and ranged read of the result.
	h, err := filesHash(context.Background(), e, js(xferArgs{Path: dst}))
	if err != nil || h.(FileHash).SHA256 != hexsum(data) {
		t.Fatal(err)
	}
	res, run, err := filesReadRange(context.Background(), e, js(xferArgs{Path: dst, Offset: int64(len(data)) - 100, Length: 1 << 20}))
	if err != nil || res.(map[string]any)["length"].(int64) != 100 {
		t.Fatal(err, res)
	}
	c1, c2 := net.Pipe()
	go func() { run(c2); c2.Close() }()
	tail, _ := io.ReadAll(c1)
	if string(tail) != string(data[len(data)-100:]) {
		t.Fatal("range content")
	}
}

func TestTransferBoundaries(t *testing.T) {
	e, root := xex(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600)
	os.Symlink(outside, filepath.Join(root, "escape"))
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "link"))
	for _, p := range []string{filepath.Join(outside, "secret"), filepath.Join(root, "escape", "secret"), root + "/../" + filepath.Base(outside) + "/secret"} {
		if _, err := filesHash(context.Background(), e, js(xferArgs{Path: p})); err == nil {
			t.Errorf("read outside roots via %s", p)
		}
	}
	// A symlink as the final component is not followed on open.
	if _, err := e.openWithin(filepath.Join(root, "link"), os.O_RDONLY, 0); err == nil {
		t.Error("followed a symlink to outside the roots")
	}
	for _, id := range []string{"../../x", "ABC", "", strings.Repeat("a", 60)} {
		if _, err := filesPart(context.Background(), e, js(xferArgs{Path: filepath.Join(root, "f"), ID: id})); err == nil {
			t.Errorf("accepted transfer id %q", id)
		}
	}
	if _, _, err := filesWriteRange(context.Background(), e, js(xferArgs{Path: filepath.Join(root, "f"), ID: "abcdefgh", Length: MaxRange + 1, SHA256: strings.Repeat("0", 64)})); err == nil {
		t.Error("oversized range accepted")
	}
}

func TestFilesFind(t *testing.T) {
	e, root := xex(t)
	os.MkdirAll(filepath.Join(root, "a", "b"), 0o755)
	os.WriteFile(filepath.Join(root, "a", "b", "Report.PDF"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "a", "notes.txt"), []byte("x"), 0o644)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "report-secret.pdf"), []byte("x"), 0o644)
	os.Symlink(outside, filepath.Join(root, "a", "link"))
	r, err := filesFind(context.Background(), e, js(map[string]string{"path": root, "pattern": "report"}))
	if err != nil {
		t.Fatal(err)
	}
	hits := r.(map[string]any)["hits"].([]FindHit)
	if len(hits) != 1 || !strings.HasSuffix(hits[0].Path, "Report.PDF") {
		t.Fatalf("%+v (must not follow the symlink outside)", hits)
	}
	if _, err := filesFind(context.Background(), e, js(map[string]string{"path": outside, "pattern": "x"})); err == nil {
		t.Fatal("searched outside roots")
	}
}
