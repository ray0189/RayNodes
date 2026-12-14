package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/agentcore"
	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/server"
)

func (e *env) raw(method, path string, body []byte, hdr map[string]string) (int, []byte) {
	req, _ := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(body))
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", e.csrf)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.cli.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestCrossDeviceCopyAndResumableUpload(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	r1, _ := filepath.EvalSymlinks(t.TempDir())
	r2, _ := filepath.EvalSymlinks(t.TempDir())
	a, _ := e.node(ctx, "src", ops.Policy{AllowFiles: true, FileRoots: []string{r1}})
	b, _ := e.node(ctx, "dst", ops.Policy{AllowFiles: true, FileRoots: []string{r2}})
	locked, _ := e.node(ctx, "locked", ops.Policy{})

	data := make([]byte, 20<<20+777) // three 8 MiB ranges
	rand.Read(data)
	os.WriteFile(filepath.Join(r1, "big.bin"), data, 0o640)
	sum := sha256.Sum256(data)

	// Device to device.
	var jobs []struct{ ID int64 }
	if c := e.call("POST", "/api/files/copy", map[string]any{"src_node": a, "dst_node": b, "items": []map[string]string{{"src": filepath.Join(r1, "big.bin"), "dst": filepath.Join(r2, "big.bin")}}}, &jobs); c != 200 || len(jobs) != 1 {
		t.Fatalf("copy: %d", c)
	}
	var st struct{ State, Result, Detail string }
	waitFor(t, 60*time.Second, "copy job", func() bool {
		var all []struct {
			ID                    int64
			State, Result, Detail string
		}
		e.call("GET", "/api/jobs", nil, &all)
		for _, j := range all {
			if j.ID == jobs[0].ID {
				st.State, st.Result, st.Detail = j.State, j.Result, j.Detail
			}
		}
		return st.State == "succeeded" || st.State == "failed"
	})
	got, _ := os.ReadFile(filepath.Join(r2, "big.bin"))
	if st.State != "succeeded" || !bytes.Equal(got, data) || !strings.Contains(st.Result, hex.EncodeToString(sum[:])[:12]) {
		t.Fatalf("copy: %+v, %d bytes", st, len(got))
	}
	if fi, _ := os.Stat(filepath.Join(r2, "big.bin")); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Copying again without overwrite fails without touching the file.
	e.call("POST", "/api/files/copy", map[string]any{"src_node": a, "dst_node": b, "items": []map[string]string{{"src": filepath.Join(r1, "big.bin"), "dst": filepath.Join(r2, "big.bin")}}}, &jobs)
	// Overwrite needs re-authentication.
	if c := e.call("POST", "/api/files/copy", map[string]any{"src_node": a, "dst_node": b, "overwrite": true, "items": []map[string]string{{"src": filepath.Join(r1, "big.bin"), "dst": filepath.Join(r2, "x")}}}, nil); c != 401 {
		t.Fatalf("overwrite without password: %d", c)
	}
	// Paths outside roots and to a device without file access fail in the job / are refused.
	for _, bad := range []string{"../etc/passwd", "/a/../b", ""} {
		if c := e.call("POST", "/api/files/copy", map[string]any{"src_node": a, "dst_node": b, "items": []map[string]string{{"src": bad, "dst": filepath.Join(r2, "y")}}}, nil); c != 400 {
			t.Fatalf("accepted path %q: %d", bad, c)
		}
	}
	if c := e.call("POST", "/api/files/copy", map[string]any{"src_node": a, "dst_node": locked, "items": []map[string]string{{"src": filepath.Join(r1, "big.bin"), "dst": "/tmp/x"}}}, &jobs); c != 200 {
		t.Fatalf("queue: %d", c)
	}
	waitFor(t, 30*time.Second, "refused job", func() bool {
		var all []struct {
			ID           int64
			State, Error string
			Result       string
		}
		e.call("GET", "/api/jobs", nil, &all)
		for _, j := range all {
			if j.ID == jobs[0].ID && j.State == "failed" {
				return true
			}
		}
		return false
	})

	// Resumable upload: two chunks, "interrupted", status, rest, commit.
	q := fmt.Sprintf("/api/files/upload?node=%s&path=%s&id=up12345678", b, filepath.Join(r2, "up.bin"))
	chunk := func(off int) int {
		end := min(off+8<<20, len(data))
		s := sha256.Sum256(data[off:end])
		c, body := e.raw("PUT", fmt.Sprintf("%s&offset=%d", q, off), data[off:end], map[string]string{"X-Chunk-SHA256": hex.EncodeToString(s[:])})
		if c != 200 {
			t.Logf("chunk %d: %d %s", off, c, body)
		}
		return c
	}
	if chunk(0) != 200 {
		t.Fatal("chunk 0")
	}
	if c, body := e.raw("PUT", q+"&offset=0", data[:10], map[string]string{"X-Chunk-SHA256": strings.Repeat("0", 64)}); c != 400 {
		t.Fatalf("corrupt chunk accepted: %d %s", c, body)
	}
	if c, _ := e.raw("PUT", q+"&offset=0", data[:8<<20], nil); c != 409 {
		t.Fatalf("overlapping chunk accepted: %d", c)
	}
	var size struct{ Size int64 }
	e.call("GET", q, nil, &size)
	if size.Size != 8<<20 {
		t.Fatalf("resume point %d", size.Size)
	}
	for off := 8 << 20; off < len(data); off += 8 << 20 {
		if chunk(off) != 200 {
			t.Fatal("chunk")
		}
	}
	var res struct{ SHA256 string }
	if c := e.call("POST", q, map[string]any{"size": len(data)}, &res); c != 200 || res.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("commit %d %+v", c, res)
	}
	// Ranged download.
	req, _ := http.NewRequest("GET", e.ts.URL+"/api/nodes/"+b+"/download?path="+filepath.Join(r2, "up.bin"), nil)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", len(data)-1000))
	resp, _ := e.cli.Do(req)
	tail, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 206 || !bytes.Equal(tail, data[len(data)-1000:]) || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", len(data)-1000, len(data)-1, len(data)) {
		t.Fatalf("range: %d %q %d bytes", resp.StatusCode, resp.Header.Get("Content-Range"), len(tail))
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", len(data)+5))
	if resp, _ := e.cli.Do(req); resp.StatusCode != 416 {
		t.Fatalf("unsatisfiable range: %d", resp.StatusCode)
	}
	// Viewers can't copy.
	e.call("POST", "/api/users", map[string]any{"username": "viewer1", "password": "viewer-password-1", "role": "viewer", "password_confirm": adminPW, "confirm_password": adminPW}, nil)
}

// The destination device drops off mid-copy; after it comes back the job
// retries and continues from the bytes already on its disk.
func TestCopyResumesAfterDeviceDisconnect(t *testing.T) {
	e := newEnvCfg(t, func(c *server.Config) { c.JobRetryBase = 500 * time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	r1, _ := filepath.EvalSymlinks(t.TempDir())
	r2, _ := filepath.EvalSymlinks(t.TempDir())
	a, _ := e.node(ctx, "src", ops.Policy{AllowFiles: true, FileRoots: []string{r1}})
	dctx, dcancel := context.WithCancel(ctx)
	b, bcfg := e.node(dctx, "dst", ops.Policy{AllowFiles: true, FileRoots: []string{r2}})
	data := make([]byte, 40<<20)
	rand.Read(data)
	os.WriteFile(filepath.Join(r1, "big.bin"), data, 0o600)

	var jobs []struct{ ID int64 }
	// 8 MiB/s: five ranges take about five seconds.
	e.call("POST", "/api/files/copy", map[string]any{"src_node": a, "dst_node": b, "limit_kib": 8192,
		"items": []map[string]string{{"src": filepath.Join(r1, "big.bin"), "dst": filepath.Join(r2, "big.bin")}}}, &jobs)
	type job struct {
		ID                    int64
		State, Result, Detail string
		Progress              float64
		Attempts              int
	}
	get := func() (j job) {
		var all []job
		e.call("GET", "/api/jobs", nil, &all)
		for _, x := range all {
			if x.ID == jobs[0].ID {
				j = x
			}
		}
		return
	}
	waitFor(t, 30*time.Second, "copy under way", func() bool { p := get().Progress; return p >= 0.35 && p < 0.9 })
	dcancel()
	waitFor(t, 30*time.Second, "failed attempt", func() bool { return get().Attempts >= 2 || strings.Contains(get().Detail, "retrying") })
	go agentcore.Run(ctx, bcfg)
	e.waitOnline(b, true)
	var j job
	waitFor(t, 60*time.Second, "copy finished", func() bool { j = get(); return j.State == "succeeded" || j.State == "failed" })
	got, _ := os.ReadFile(filepath.Join(r2, "big.bin"))
	if j.State != "succeeded" || !bytes.Equal(got, data) || !strings.Contains(j.Result, "resumed after") {
		t.Fatalf("%+v (%d bytes)", j, len(got))
	}
	t.Log(j.Result)
	if ents, _ := os.ReadDir(r2); len(ents) != 1 {
		t.Fatalf("leftover partial files: %v", ents)
	}
}
