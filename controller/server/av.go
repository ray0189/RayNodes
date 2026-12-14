package server

// Antivirus (opt-in module "antivirus"): ClamAV scans on devices whose
// policy allows them, on a schedule or on demand, as jobs. Detections raise
// a security notification; quarantine is either automatic (per device
// policy, set by an administrator) or a re-authenticated administrator
// action. Release and delete of quarantined files also need
// re-authentication. The device re-checks every quarantine request with
// ClamAV and restores only to the path it recorded itself.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	cron "github.com/robfig/cron/v3"
)

type avSched struct {
	mu   sync.Mutex
	cron *cron.Cron
}

type avJobArgs struct {
	Paths          []string `json:"paths"`
	MaxFileMiB     int      `json:"max_file_mib"`
	AutoQuarantine bool     `json:"auto_quarantine"`
}

func (s *Server) reloadAVSchedule() {
	s.avsched.mu.Lock()
	defer s.avsched.mu.Unlock()
	if s.avsched.cron != nil {
		s.avsched.cron.Stop()
	}
	c := cron.New(cron.WithParser(cronParser))
	ps, _ := s.Store.AVPolicies()
	for _, p := range ps {
		if p.Schedule == "" {
			continue
		}
		node := p.NodeID
		c.AddFunc(p.Schedule, func() {
			if !s.modOn("antivirus") {
				return
			}
			if _, err := s.enqueueAVScan(node, "controller:schedule", nil); err != nil {
				s.audit("system", "av.schedule", node, "failure", err.Error(), "")
			}
		})
	}
	c.Start()
	s.avsched.cron = c
}

func (s *Server) enqueueAVScan(node, actor string, paths []string) (*store.Job, error) {
	p := s.Store.AVPolicy(node)
	a := avJobArgs{Paths: paths, MaxFileMiB: 100}
	if p != nil {
		a.MaxFileMiB, a.AutoQuarantine = p.MaxFileMiB, p.AutoQuarantine
		if len(a.Paths) == 0 {
			a.Paths = p.Paths
		}
	}
	if len(a.Paths) == 0 {
		return nil, errors.New("no paths to scan: set them in the device's antivirus policy or in the request")
	}
	if err := (&ops.AVScanArgs{Paths: a.Paths, MaxFileMiB: a.MaxFileMiB}).Validate(); err != nil {
		return nil, err
	}
	js, _ := s.Store.Jobs(maxQueued)
	for _, j := range js {
		if j.Kind == "av.scan" && j.NodeID == node && (j.State == store.JobQueued || j.State == store.JobRunning) {
			return nil, errors.New("a scan of this device is already queued or running")
		}
	}
	return s.enqueueJob("av.scan", node, "Antivirus scan of "+s.hostname(node), actor, a)
}

func init() {
	jobKinds["av.scan"] = jobKind{Module: "antivirus", MaxAttempts: 2, Timeout: 12 * time.Hour,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			var a avJobArgs
			if json.Unmarshal([]byte(j.Args), &a) != nil {
				return "", permanent(errors.New("invalid job"))
			}
			sc := store.AVScan{NodeID: j.NodeID, At: s.now().Unix(), Paths: a.Paths, Detections: []store.AVDetection{}}
			fail := func(err error) (string, error) {
				if j.Attempts >= j.MaxAttempts || ctx.Err() != nil || finalErr(err) {
					sc.Status, sc.Detail = "failed", clip(err.Error(), 300)
					s.Store.AddAVScan(sc)
				}
				return "", err
			}
			conn, _, err := s.nodeOp(ctx, j.NodeID, "controller:antivirus", "av.scan", ops.AVScanArgs{Paths: a.Paths, MaxFileMiB: a.MaxFileMiB}, 2*time.Minute)
			if err != nil {
				return fail(err)
			}
			raw, err := readFrames(ctx, conn, 10*time.Minute, report)
			if err != nil {
				return fail(err)
			}
			var res ops.AVScanResult
			if json.Unmarshal(raw, &res) != nil {
				return fail(permanent(errors.New("invalid scan result from the device")))
			}
			sc.Seconds = res.Seconds
			for _, d := range res.Detections {
				if len(sc.Detections) >= 5000 || !filepath.IsAbs(d.Path) || len(d.Path) > 4096 || len(d.Signature) > 200 {
					continue
				}
				sc.Detections = append(sc.Detections, store.AVDetection{Path: d.Path, Signature: d.Signature})
			}
			quarantined := 0
			if a.AutoQuarantine {
				for i := range sc.Detections {
					if i >= 200 {
						sc.Detections[i].Error = "not quarantined automatically (more than 200 detections)"
						continue
					}
					_, qraw, err := s.nodeOp(ctx, j.NodeID, "controller:antivirus", "av.quarantine", map[string]string{"path": sc.Detections[i].Path}, 10*time.Minute)
					if err != nil {
						sc.Detections[i].Error = clip(err.Error(), 200)
						continue
					}
					var it ops.QuarantineItem
					json.Unmarshal(qraw, &it)
					sc.Detections[i].Quarantined = it.ID
					quarantined++
					s.audit("controller:antivirus", "av.quarantine", j.NodeID, "success", sc.Detections[i].Path+" ("+sc.Detections[i].Signature+")", "")
				}
			}
			sc.Status = "clean"
			sc.Detail = fmt.Sprintf("%d detections", len(sc.Detections))
			if res.Truncated {
				sc.Detail += " (list truncated)"
			}
			if res.Errors > 0 {
				sc.Detail += fmt.Sprintf("; %d files could not be scanned", res.Errors)
			}
			if a.AutoQuarantine {
				sc.Detail += fmt.Sprintf("; %d quarantined", quarantined)
			}
			if len(sc.Detections) > 0 {
				sc.Status = "detected"
				var list []string
				for _, d := range sc.Detections[:min(5, len(sc.Detections))] {
					list = append(list, d.Path+" ("+d.Signature+")")
				}
				msg := strings.Join(list, "; ")
				if len(sc.Detections) > 5 {
					msg += fmt.Sprintf(" and %d more", len(sc.Detections)-5)
				}
				s.raise(signal{Key: fmt.Sprintf("security.av:%s:%d", j.NodeID, s.now().UnixNano()), Open: true, Point: true, Severity: "critical", Nodes: []string{j.NodeID},
					Title: fmt.Sprintf("ClamAV found %d infected file(s) on %s", len(sc.Detections), s.hostname(j.NodeID)), Message: msg})
			}
			s.Store.AddAVScan(sc)
			return fmt.Sprintf("%s in %d s", sc.Detail, sc.Seconds), nil
		}}
}

func (s *Server) handleAV(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ps, _ := s.Store.AVPolicies()
	scans, _ := s.Store.AVScans(500)
	vp := []store.AVPolicy{}
	for _, p := range ps {
		if s.can(rc.user, p.NodeID, protocol.CapAntivirus) {
			vp = append(vp, p)
		}
	}
	vs := []store.AVScan{}
	for _, sc := range scans {
		if s.can(rc.user, sc.NodeID, protocol.CapAntivirus) {
			vs = append(vs, sc)
		}
	}
	writeJSON(w, 200, map[string]any{"policies": vp, "scans": vs})
}

func (s *Server) handleAVPolicy(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.AVPolicy
		Delete bool `json:"delete"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	n, err := s.Store.GetNode(req.NodeID)
	if err != nil || n == nil {
		writeErr(w, 404, "no such device")
		return
	}
	if !req.Delete {
		if err := (&ops.AVScanArgs{Paths: req.Paths, MaxFileMiB: req.MaxFileMiB}).Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if req.Schedule != "" {
			if _, err := cronParser.Parse(req.Schedule); err != nil {
				writeErr(w, 400, "invalid schedule")
				return
			}
		}
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	if req.Delete {
		err = s.Store.DeleteAVPolicy(req.NodeID)
	} else {
		req.UpdatedBy = rc.user.Username
		err = s.Store.SaveAVPolicy(req.AVPolicy)
	}
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(rc.user.Username, "av.policy", req.NodeID, "success", fmt.Sprintf("paths=%s schedule=%q auto_quarantine=%v delete=%v", strings.Join(req.Paths, ","), req.Schedule, req.AutoQuarantine, req.Delete), rc.ip)
	s.reloadAVSchedule()
	s.handleAV(w, r, rc)
}

func (s *Server) handleAVScan(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Node  string   `json:"node"`
		Paths []string `json:"paths"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.can(rc.user, req.Node, protocol.CapAntivirus) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	j, err := s.enqueueAVScan(req.Node, rc.user.Username, req.Paths)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, j)
}

func (s *Server) handleAVQuarantineList(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	node := r.URL.Query().Get("node")
	if !s.can(rc.user, node, protocol.CapAntivirus) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	_, raw, err := s.nodeOp(r.Context(), node, rc.user.Username, "av.list", nil, time.Minute)
	if err != nil {
		writeErr(w, 502, clip(err.Error(), 200))
		return
	}
	var items []ops.QuarantineItem
	if json.Unmarshal(raw, &items) != nil {
		writeErr(w, 502, "invalid answer from the device")
		return
	}
	writeJSON(w, 200, items)
}

// handleAVAction: quarantine a detected file, release or delete a
// quarantined one (admin, re-authenticated, audited).
func (s *Server) handleAVAction(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Node   string `json:"node"`
		Action string `json:"action"` // quarantine | release | delete
		Path   string `json:"path"`
		ID     string `json:"id"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.can(rc.user, req.Node, protocol.CapAntivirus) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	op, args, what := "", map[string]string{}, ""
	switch req.Action {
	case "quarantine":
		op, args["path"], what = "av.quarantine", req.Path, req.Path
	case "release":
		op, args["id"], what = "av.release", req.ID, req.ID
	case "delete":
		op, args["id"], what = "av.delete", req.ID, req.ID
	default:
		writeErr(w, 400, "unknown action")
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	_, raw, err := s.nodeOp(r.Context(), req.Node, rc.user.Username, op, args, 10*time.Minute)
	s.audit(rc.user.Username, op, req.Node, outcome(err), clip(what, 300), rc.ip)
	if err != nil {
		writeErr(w, 409, clip(err.Error(), 300))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}
