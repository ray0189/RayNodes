package server

// Transfers between devices, and resumable browser uploads and downloads.
//
// A device-to-device copy is a job: the controller reads the source in
// 8 MiB ranges and writes them to a partial file on the destination, which
// only accepts a range that continues exactly where the partial file ends
// and whose SHA-256 matches. After a failure, a cancellation that is later
// retried, or a controller restart, the copy resumes from the bytes
// already on the destination's disk. Commit checks the whole file's size
// and SHA-256 against the source before renaming it into place.
//
// Data is relayed through the controller over each device's mutually
// authenticated, encrypted connection; devices never connect to each other
// (direct device-to-device transfer is not implemented).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

const xferChunk = 8 << 20

func newTransferID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return strings.ToLower(hex.EncodeToString(b))
}

type copyArgs struct {
	ID        string `json:"id"`
	SrcNode   string `json:"src_node"`
	SrcPath   string `json:"src_path"`
	DstNode   string `json:"dst_node"`
	DstPath   string `json:"dst_path"`
	Overwrite bool   `json:"overwrite"`
	LimitKiB  int    `json:"limit_kib"`
}

type rangeMeta struct {
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
}

// readRange fetches one range from a device and checks its digest.
func (s *Server) readRange(ctx context.Context, node, actor, p string, off, n int64) ([]byte, rangeMeta, error) {
	var m rangeMeta
	st, res, err := s.nodeOp(ctx, node, actor, "files.read_range", map[string]any{"path": p, "offset": off, "length": n}, time.Minute)
	if err != nil {
		return nil, m, err
	}
	defer st.Close()
	if json.Unmarshal(res, &m) != nil || m.Length < 0 || m.Length > ops.MaxRange {
		return nil, m, errors.New("invalid range response")
	}
	st.SetReadDeadline(time.Now().Add(2 * time.Minute))
	buf := make([]byte, m.Length)
	if _, err := io.ReadFull(st, buf); err != nil {
		return nil, m, fmt.Errorf("reading from device: %w", err)
	}
	sum := sha256.Sum256(buf)
	if hex.EncodeToString(sum[:]) != m.SHA256 {
		return nil, m, errors.New("range checksum mismatch while reading")
	}
	return buf, m, nil
}

// writeRange sends one range to a device's partial file.
func (s *Server) writeRange(ctx context.Context, node, actor, p, id string, off int64, data []byte) error {
	sum := sha256.Sum256(data)
	st, _, err := s.nodeOp(ctx, node, actor, "files.write_range", map[string]any{"path": p, "id": id, "offset": off, "length": len(data), "sha256": hex.EncodeToString(sum[:])}, time.Minute)
	if err != nil {
		return err
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(2 * time.Minute))
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], uint64(len(data)))
	if _, err := st.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := st.Write(data); err != nil {
		return err
	}
	var resp protocol.OpResponse
	if err := frame.ReadJSON(st, &resp, frame.DefaultMax); err != nil {
		return fmt.Errorf("device did not confirm the write: %w", err)
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

func (s *Server) partSize(ctx context.Context, node, actor, p, id string) (int64, error) {
	_, raw, err := s.nodeOp(ctx, node, actor, "files.part", map[string]string{"path": p, "id": id}, time.Minute)
	if err != nil {
		return 0, err
	}
	var r struct{ Size int64 }
	json.Unmarshal(raw, &r)
	return r.Size, nil
}

func init() {
	jobKinds["transfer.copy"] = jobKind{Module: "files", MaxAttempts: 5, Timeout: 48 * time.Hour,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			var a copyArgs
			if err := json.Unmarshal([]byte(j.Args), &a); err != nil {
				return "", permanent(errors.New("invalid job"))
			}
			actor := j.CreatedBy
			report(0, "hashing the source")
			_, raw, err := s.nodeOp(ctx, a.SrcNode, actor, "files.hash", map[string]string{"path": a.SrcPath}, 6*time.Hour)
			if err != nil {
				return "", err
			}
			var src ops.FileHash
			if json.Unmarshal(raw, &src) != nil {
				return "", errors.New("invalid hash response")
			}
			off, err := s.partSize(ctx, a.DstNode, actor, a.DstPath, a.ID)
			if err != nil {
				return "", err
			}
			if off > src.Size {
				s.nodeOp(ctx, a.DstNode, actor, "files.abort", map[string]string{"path": a.DstPath, "id": a.ID}, time.Minute)
				off = 0
			}
			resumed := off
			start := time.Now()
			sent := int64(0)
			for off < src.Size {
				if err := ctx.Err(); err != nil {
					return "", err
				}
				n := min(int64(xferChunk), src.Size-off)
				buf, m, err := s.readRange(ctx, a.SrcNode, actor, a.SrcPath, off, n)
				if err != nil {
					return "", err
				}
				if m.Size != src.Size || m.MTime != src.MTime {
					s.nodeOp(context.Background(), a.DstNode, actor, "files.abort", map[string]string{"path": a.DstPath, "id": a.ID}, time.Minute)
					return "", permanent(errors.New("the source file changed during the copy; start it again"))
				}
				if int64(len(buf)) != n {
					return "", errors.New("short read from the source")
				}
				if err := s.writeRange(ctx, a.DstNode, actor, a.DstPath, a.ID, off, buf); err != nil {
					return "", err
				}
				off += n
				sent += n
				if a.LimitKiB > 0 { // average rate limit
					want := time.Duration(float64(sent) / float64(a.LimitKiB*1024) * float64(time.Second))
					if d := want - time.Since(start); d > 0 {
						select {
						case <-ctx.Done():
							return "", ctx.Err()
						case <-time.After(d):
						}
					}
				}
				rate := float64(sent) / max(time.Since(start).Seconds(), 0.001)
				report(float64(off)/float64(max(src.Size, 1)), fmt.Sprintf("%s of %s, %s/s", humanSize(off), humanSize(src.Size), humanSize(int64(rate))))
			}
			report(0.999, "verifying")
			_, raw, err = s.nodeOp(ctx, a.DstNode, actor, "files.commit", map[string]any{"path": a.DstPath, "id": a.ID, "size": src.Size, "sha256": src.SHA256, "mode": src.Mode, "overwrite": a.Overwrite}, 6*time.Hour)
			if err != nil {
				if strings.Contains(err.Error(), "verification failed") || strings.Contains(err.Error(), "exists") {
					return "", permanent(err)
				}
				return "", err
			}
			msg := fmt.Sprintf("%s copied and verified (SHA-256 %s…)", humanSize(src.Size), src.SHA256[:12])
			if resumed > 0 {
				msg += fmt.Sprintf("; resumed after %s", humanSize(resumed))
			}
			return msg, nil
		}}
}

func cleanAbs(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p && !strings.ContainsRune(p, 0)
}

// handleCopy queues device-to-device copies (files permission on both).
func (s *Server) handleCopy(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Items []struct {
			Src string `json:"src"`
			Dst string `json:"dst"`
		} `json:"items"`
		SrcNode   string `json:"src_node"`
		DstNode   string `json:"dst_node"`
		Overwrite bool   `json:"overwrite"`
		LimitKiB  int    `json:"limit_kib"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.can(rc.user, req.SrcNode, protocol.CapFiles) || !s.can(rc.user, req.DstNode, protocol.CapFiles) {
		writeErr(w, 403, "you need file access on both devices")
		return
	}
	if len(req.Items) == 0 || len(req.Items) > 100 || req.LimitKiB < 0 {
		writeErr(w, 400, "1-100 files per request")
		return
	}
	for _, it := range req.Items {
		if !cleanAbs(it.Src) || !cleanAbs(it.Dst) {
			writeErr(w, 400, "paths must be clean and absolute")
			return
		}
	}
	if req.Overwrite && !s.reauth(w, rc, req.confirm) {
		return
	}
	out := []*store.Job{}
	for _, it := range req.Items {
		a := copyArgs{ID: newTransferID(), SrcNode: req.SrcNode, SrcPath: it.Src, DstNode: req.DstNode, DstPath: it.Dst, Overwrite: req.Overwrite, LimitKiB: req.LimitKiB}
		j, err := s.enqueueJob("transfer.copy", req.DstNode, fmt.Sprintf("Copy %s:%s → %s:%s", s.hostname(req.SrcNode), it.Src, s.hostname(req.DstNode), it.Dst), rc.user.Username, a)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		out = append(out, j)
	}
	writeJSON(w, 200, out)
}

// ---- resumable browser uploads: chunks of up to 8 MiB; the controller
// checks each chunk's digest end to end to the device.

func (s *Server) uploadTarget(w http.ResponseWriter, r *http.Request, rc *reqCtx) (node, p, id string, ok bool) {
	q := r.URL.Query()
	node, p, id = q.Get("node"), q.Get("path"), q.Get("id")
	if !s.can(rc.user, node, protocol.CapFiles) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	if !cleanAbs(p) || len(id) < 8 || len(id) > 40 {
		writeErr(w, 400, "invalid path or upload id")
		return
	}
	return node, p, id, true
}

func (s *Server) handleUploadStatus(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	node, p, id, ok := s.uploadTarget(w, r, rc)
	if !ok {
		return
	}
	n, err := s.partSize(r.Context(), node, rc.user.Username, p, id)
	if err != nil {
		writeErr(w, 502, clip(err.Error(), 200))
		return
	}
	writeJSON(w, 200, map[string]int64{"size": n})
}

func (s *Server) handleUploadChunk(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	node, p, id, ok := s.uploadTarget(w, r, rc)
	if !ok {
		return
	}
	off, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || off < 0 || r.ContentLength <= 0 || r.ContentLength > xferChunk {
		writeErr(w, 400, "offset and a body of up to 8 MiB are required")
		return
	}
	buf := make([]byte, r.ContentLength)
	if _, err := io.ReadFull(http.MaxBytesReader(w, r.Body, xferChunk), buf); err != nil {
		writeErr(w, 400, "incomplete chunk")
		return
	}
	if want := r.Header.Get("X-Chunk-SHA256"); want != "" {
		sum := sha256.Sum256(buf)
		if hex.EncodeToString(sum[:]) != want {
			writeErr(w, 400, "chunk checksum mismatch")
			return
		}
	}
	if err := s.writeRange(r.Context(), node, rc.user.Username, p, id, off, buf); err != nil {
		writeErr(w, 409, clip(err.Error(), 200))
		return
	}
	writeJSON(w, 200, map[string]int64{"size": off + int64(len(buf))})
}

func (s *Server) handleUploadCommit(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	node, p, id, ok := s.uploadTarget(w, r, rc)
	if !ok {
		return
	}
	var req struct {
		Size      int64  `json:"size"`
		SHA256    string `json:"sha256"`
		Overwrite bool   `json:"overwrite"`
		Abort     bool   `json:"abort"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Abort {
		_, _, err := s.nodeOp(r.Context(), node, rc.user.Username, "files.abort", map[string]string{"path": p, "id": id}, time.Minute)
		writeJSON(w, 200, map[string]bool{"ok": err == nil})
		return
	}
	_, raw, err := s.nodeOp(r.Context(), node, rc.user.Username, "files.commit", map[string]any{"path": p, "id": id, "size": req.Size, "sha256": req.SHA256, "overwrite": req.Overwrite}, time.Hour)
	s.audit(rc.user.Username, "files.upload", node, outcome(err), p, rc.ip)
	if err != nil {
		writeErr(w, 409, clip(err.Error(), 200))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

// handleRangeDownload serves a file with HTTP Range support (resumable in
// browsers and curl -C -), reading 8 MiB ranges from the device.
func (s *Server) handleRangeDownload(w http.ResponseWriter, r *http.Request, rc *reqCtx, node, p string) {
	_, raw, err := s.nodeOp(r.Context(), node, rc.user.Username, "files.read_range", map[string]any{"path": p, "offset": 0, "length": 1}, time.Minute)
	if err != nil {
		writeErr(w, 502, clip(err.Error(), 200))
		return
	}
	var m rangeMeta
	json.Unmarshal(raw, &m)
	start, end := int64(0), m.Size-1
	status := 200
	if h := r.Header.Get("Range"); h != "" {
		var a, b int64 = -1, -1
		spec := strings.TrimPrefix(h, "bytes=")
		parts := strings.SplitN(spec, "-", 2)
		if len(parts) == 2 && !strings.Contains(spec, ",") {
			if parts[0] != "" {
				a, _ = strconv.ParseInt(parts[0], 10, 64)
			}
			if parts[1] != "" {
				b, _ = strconv.ParseInt(parts[1], 10, 64)
			}
		}
		switch {
		case a >= 0 && a < m.Size:
			start = a
			if b >= a && b < m.Size {
				end = b
			}
		case a < 0 && b > 0:
			start = max(m.Size-b, 0)
		default:
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(m.Size, 10))
			writeErr(w, 416, "range not satisfiable")
			return
		}
		status = 206
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, m.Size))
	}
	s.audit(rc.user.Username, "files.download", node, "success", p, rc.ip)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+unsafeName.ReplaceAllString(path.Base(p), "_")+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	w.WriteHeader(status)
	for off := start; off <= end; {
		n := min(int64(xferChunk), end-off+1)
		buf, rm, err := s.readRange(r.Context(), node, rc.user.Username, p, off, n)
		if err != nil || rm.MTime != m.MTime || rm.Size != m.Size {
			return // the client sees a short body and can resume
		}
		if _, err := w.Write(buf); err != nil {
			return
		}
		off += int64(len(buf))
		if len(buf) == 0 {
			return
		}
	}
}
