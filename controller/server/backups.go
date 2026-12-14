package server

// Backup plans: what to back up on which device, where to, when, and how
// long to keep it. The engine is restic, run on the device by the
// privileged helper (see agent/ops/backup.go); the controller schedules
// runs as jobs and keeps each plan's repository credentials sealed with
// AES-256-GCM under a purpose bound to the plan's device, so a sealed value
// cannot be replayed for another device. A device receives only its own
// plans' credentials, and only for the duration of a job.
//
// Protected history: on an append-only target (rest-server --append-only,
// or object-locked buckets) RayNodes never asks the device to delete
// snapshots, so a compromised device cannot erase its history. Retention
// for such repositories must run where delete rights live.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/robfig/cron/v3"
)

const maxBackupPlans = 500

type backupSched struct {
	mu   sync.Mutex
	cron *cron.Cron
}

func sealPurpose(node string) string { return "backup-repo:" + node }

func (s *Server) planRepo(p *store.BackupPlan) (*ops.RepoConfig, error) {
	plain, err := s.unseal(p.RepoSealed, sealPurpose(p.NodeID))
	if err != nil {
		return nil, errors.New("the plan's repository credentials cannot be decrypted")
	}
	var rc ops.RepoConfig
	if err := json.Unmarshal([]byte(plain), &rc); err != nil {
		return nil, errors.New("the plan's repository credentials are damaged")
	}
	return &rc, nil
}

func (s *Server) reloadBackupSchedule() {
	s.bsched.mu.Lock()
	defer s.bsched.mu.Unlock()
	if s.bsched.cron != nil {
		s.bsched.cron.Stop()
	}
	c := cron.New(cron.WithParser(cronParser))
	ps, _ := s.Store.BackupPlans()
	for _, p := range ps {
		if !p.Enabled || p.Schedule == "" {
			continue
		}
		id, name := p.ID, p.Name
		c.AddFunc(p.Schedule, func() {
			if !s.modOn("backups") {
				return
			}
			if _, err := s.enqueuePlanJob("backup.run", id, "scheduled", "Backup "+name); err != nil {
				s.audit("system", "backup.schedule", strconv.FormatInt(id, 10), "failure", err.Error(), "")
			}
		})
	}
	c.Start()
	s.bsched.cron = c
}

type planJobArgs struct {
	Plan     int64    `json:"plan"`
	Snapshot string   `json:"snapshot,omitempty"`
	Include  []string `json:"include,omitempty"`
	Target   string   `json:"target,omitempty"`
	Node     string   `json:"node,omitempty"` // restore destination
}

// enqueuePlanJob refuses a second active job of the same kind for a plan.
func (s *Server) enqueuePlanJob(kind string, plan int64, actor, title string) (*store.Job, error) {
	return s.enqueuePlanJobArgs(kind, planJobArgs{Plan: plan}, actor, title)
}

func (s *Server) enqueuePlanJobArgs(kind string, a planJobArgs, actor, title string) (*store.Job, error) {
	p, err := s.Store.BackupPlan(a.Plan)
	if err != nil || p == nil {
		return nil, errors.New("no such backup plan")
	}
	js, _ := s.Store.Jobs(maxQueued)
	for _, j := range js {
		if j.Kind != kind || (j.State != store.JobQueued && j.State != store.JobRunning) {
			continue
		}
		var o planJobArgs
		if json.Unmarshal([]byte(j.Args), &o) == nil && o.Plan == a.Plan && kind != "backup.restore" {
			return nil, errors.New("this plan already has a " + kind + " job queued or running")
		}
	}
	node := p.NodeID
	if a.Node != "" {
		node = a.Node
	}
	return s.enqueueJob(kind, node, title, actor, a)
}

// readFrames consumes a backup stream until its final frame.
func readFrames(ctx context.Context, conn interface {
	Read([]byte) (int, error)
	Close() error
	SetReadDeadline(time.Time) error
}, idle time.Duration, report jobReport) (json.RawMessage, error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	conn.SetReadDeadline(time.Now().Add(idle))
	for sc.Scan() {
		conn.SetReadDeadline(time.Now().Add(idle))
		var f ops.BackupFrame
		if json.Unmarshal(sc.Bytes(), &f) != nil {
			continue
		}
		if f.Done {
			if f.Error != "" {
				return nil, errors.New(f.Error)
			}
			return f.Result, nil
		}
		report(f.P, f.D)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, errors.New("the device stopped responding during the job")
}

func jobPlan(s *Server, j store.Job) (*store.BackupPlan, *planJobArgs, *ops.RepoConfig, error) {
	var a planJobArgs
	if err := json.Unmarshal([]byte(j.Args), &a); err != nil {
		return nil, nil, nil, permanent(errors.New("invalid job"))
	}
	p, err := s.Store.BackupPlan(a.Plan)
	if err != nil || p == nil {
		return nil, nil, nil, permanent(errors.New("the backup plan was deleted"))
	}
	rc, err := s.planRepo(p)
	if err != nil {
		return nil, nil, nil, permanent(err)
	}
	return p, &a, rc, nil
}

func (s *Server) backupFailed(p *store.BackupPlan, msg string) {
	s.Store.BackupPlanResult(p.ID, false, "failed", "", msg)
	s.raise(signal{Key: fmt.Sprintf("backup.failed:%d:%d", p.ID, time.Now().Unix()), Open: true, Point: true, Severity: "warning",
		Nodes: []string{p.NodeID}, Title: fmt.Sprintf("Backup %q failed on %s", p.Name, s.hostname(p.NodeID)), Message: msg})
}

func init() {
	jobKinds["backup.run"] = jobKind{Module: "backups", MaxAttempts: 3, Timeout: 24 * time.Hour,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			p, _, rc, err := jobPlan(s, j)
			if err != nil {
				return "", err
			}
			args := ops.BackupArgs{Repo: *rc, Paths: p.Config.Paths, Excludes: p.Config.Excludes, LimitUpKiB: p.Config.LimitUpKiB, Compression: p.Config.Compression, Dumps: p.Config.Dumps, Tag: fmt.Sprintf("plan-%d", p.ID)}
			conn, _, err := s.nodeOp(ctx, p.NodeID, "controller:backup", "backup.run", args, 2*time.Minute)
			if err != nil {
				if j.Attempts >= j.MaxAttempts || finalErr(err) {
					s.backupFailed(p, err.Error())
				}
				return "", err
			}
			raw, err := readFrames(ctx, conn, 30*time.Minute, report)
			if err != nil {
				if j.Attempts >= j.MaxAttempts || ctx.Err() != nil || finalErr(err) {
					s.backupFailed(p, err.Error())
				}
				return "", err
			}
			var res ops.BackupResult
			json.Unmarshal(raw, &res)
			detail := fmt.Sprintf("%d files (%d new, %d changed), %s added", res.Files, res.FilesNew, res.FilesChanged, humanSize(res.DataAdded))
			if res.Warnings > 0 {
				detail += fmt.Sprintf("; %d files could not be read", res.Warnings)
			}
			if !p.Config.AppendOnly && p.Config.Keep.Any() {
				report(0.99, "applying retention")
				k := p.Config.Keep
				_, out, ferr := s.nodeOp(ctx, p.NodeID, "controller:backup", "backup.forget", ops.ForgetArgs{Repo: *rc, KeepLast: k.Last, KeepDaily: k.Daily, KeepWeekly: k.Weekly, KeepMonthly: k.Monthly, KeepYearly: k.Yearly}, 30*time.Minute)
				if ferr != nil {
					detail += "; retention failed: " + clip(ferr.Error(), 120)
				} else {
					var fr struct{ Removed int }
					json.Unmarshal(out, &fr)
					if fr.Removed > 0 {
						detail += fmt.Sprintf("; %d old snapshots forgotten", fr.Removed)
					}
				}
			}
			status := "ok"
			if res.Warnings > 0 {
				status = "partial"
			}
			s.Store.BackupPlanResult(p.ID, true, status, res.SnapshotID, detail)
			return "snapshot " + clip(res.SnapshotID, 8) + ": " + detail, nil
		}}
	jobKinds["backup.check"] = jobKind{Module: "backups", MaxAttempts: 2, Timeout: 24 * time.Hour,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			p, _, rc, err := jobPlan(s, j)
			if err != nil {
				return "", err
			}
			conn, _, err := s.nodeOp(ctx, p.NodeID, "controller:backup", "backup.check", map[string]any{"repo": rc, "read_data_percent": p.Config.CheckPct}, 2*time.Minute)
			if err != nil {
				return "", err
			}
			if _, err := readFrames(ctx, conn, time.Hour, report); err != nil {
				if j.Attempts >= j.MaxAttempts {
					s.backupFailed(p, "verification failed: "+err.Error())
				}
				return "", err
			}
			msg := "repository verified"
			if p.Config.CheckPct > 0 {
				msg += fmt.Sprintf(" (%d%% of data read back)", p.Config.CheckPct)
			}
			if !p.Config.AppendOnly && p.Config.Keep.Any() {
				k := p.Config.Keep
				report(0.9, "pruning unreferenced data")
				if _, _, err := s.nodeOp(ctx, p.NodeID, "controller:backup", "backup.forget", ops.ForgetArgs{Repo: *rc, KeepLast: k.Last, KeepDaily: k.Daily, KeepWeekly: k.Weekly, KeepMonthly: k.Monthly, KeepYearly: k.Yearly, Prune: true}, 6*time.Hour); err != nil {
					msg += "; prune failed: " + clip(err.Error(), 120)
				} else {
					msg += "; pruned"
				}
			}
			return msg, nil
		}}
	jobKinds["backup.restore"] = jobKind{Module: "backups", MaxAttempts: 1, Timeout: 24 * time.Hour,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			p, a, rc, err := jobPlan(s, j)
			if err != nil {
				return "", err
			}
			dest := a.Node
			if dest == "" {
				dest = p.NodeID
			}
			conn, _, err := s.nodeOp(ctx, dest, "controller:backup", "backup.restore", ops.RestoreArgs{Repo: *rc, Snapshot: a.Snapshot, Include: a.Include, Target: a.Target}, 2*time.Minute)
			if err != nil {
				return "", permanent(err)
			}
			if _, err := readFrames(ctx, conn, 30*time.Minute, report); err != nil {
				return "", permanent(err)
			}
			return "restored into " + a.Target + " on " + s.hostname(dest), nil
		}}
}

func humanSize(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	d, e := float64(n), 0
	for d >= u && e < 5 {
		d /= u
		e++
	}
	return fmt.Sprintf("%.1f %ciB", d, "KMGTP"[e-1])
}

// ---------------------------------------------------------------- API

func (s *Server) canBackup(u *store.User, node string) bool { return s.can(u, node, "backup") }

func (s *Server) handleBackupPlans(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ps, err := s.Store.BackupPlans()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	out := []store.BackupPlan{}
	for _, p := range ps {
		if s.canBackup(rc.user, p.NodeID) {
			out = append(out, p)
		}
	}
	writeJSON(w, 200, out)
}

type planReq struct {
	store.BackupPlan
	Password string            `json:"password_repo"`
	Env      map[string]string `json:"env"`
	Delete   bool              `json:"delete"`
	confirm
}

func (s *Server) handleBackupPlanSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req planReq
	if !decode(w, r, &req) {
		return
	}
	var existing *store.BackupPlan
	if req.ID != 0 {
		existing, _ = s.Store.BackupPlan(req.ID)
		if existing == nil {
			writeErr(w, 404, "no such backup plan")
			return
		}
	}
	if req.Delete {
		if existing == nil {
			writeErr(w, 404, "no such backup plan")
			return
		}
		if !s.reauth(w, rc, req.confirm) {
			return
		}
		s.Store.DeleteBackupPlan(existing.ID)
		s.reloadBackupSchedule()
		s.audit(rc.user.Username, "backup.plan.delete", existing.Name, "success", "repository left untouched", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	p := req.BackupPlan
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || utf8.RuneCountInString(p.Name) > 80 {
		writeErr(w, 400, "a name is required (up to 80 characters)")
		return
	}
	if existing != nil {
		if p.NodeID != existing.NodeID {
			writeErr(w, 400, "a plan's device cannot be changed; create a new plan")
			return
		}
		p.RepoSealed, p.CreatedBy = existing.RepoSealed, existing.CreatedBy
	} else if n, _ := s.Store.GetNode(p.NodeID); n == nil {
		writeErr(w, 400, "unknown device")
		return
	}
	if p.Schedule != "" {
		if _, err := cronParser.Parse(p.Schedule); err != nil {
			writeErr(w, 400, "invalid schedule (cron expression)")
			return
		}
	}
	k := p.Config.Keep
	for _, v := range []int{k.Last, k.Daily, k.Weekly, k.Monthly, k.Yearly} {
		if v < 0 || v > 10000 {
			writeErr(w, 400, "retention values must be 0-10000")
			return
		}
	}
	if p.Config.CheckPct < 0 || p.Config.CheckPct > 100 {
		writeErr(w, 400, "verification read percentage must be 0-100")
		return
	}
	// Credentials: new plans need them; a changed repository needs them
	// again (they never follow a changed destination).
	repo := ops.RepoConfig{Repository: strings.TrimSpace(p.RepoDisplay), Password: req.Password, Env: req.Env}
	changedRepo := existing == nil || repo.Repository != existing.RepoDisplay
	if req.Password == "" && len(req.Env) == 0 && !changedRepo {
		old, err := s.planRepo(existing)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		repo = *old
	} else if req.Password == "" {
		writeErr(w, 400, "enter the repository password (needed when creating a plan or changing its repository or credentials)")
		return
	}
	if strings.Contains(repo.Repository, "@") && strings.HasPrefix(repo.Repository, "rest:") {
		writeErr(w, 400, "put rest-server credentials in RESTIC_REST_USERNAME / RESTIC_REST_PASSWORD, not the URL")
		return
	}
	ba := ops.BackupArgs{Repo: repo, Paths: p.Config.Paths, Excludes: p.Config.Excludes, LimitUpKiB: p.Config.LimitUpKiB, Compression: p.Config.Compression, Dumps: p.Config.Dumps}
	if err := ba.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	if existing == nil {
		if ps, _ := s.Store.BackupPlans(); len(ps) >= maxBackupPlans {
			writeErr(w, 400, "too many backup plans")
			return
		}
		p.CreatedBy = rc.user.Username
	}
	b, _ := json.Marshal(repo)
	sealed, err := s.seal(string(b), sealPurpose(p.NodeID))
	if err != nil {
		writeErr(w, 500, "cannot encrypt credentials")
		return
	}
	p.RepoSealed, p.RepoDisplay = sealed, repo.Repository
	if err := s.Store.SaveBackupPlan(&p); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.reloadBackupSchedule()
	s.audit(rc.user.Username, "backup.plan.save", p.Name, "success", fmt.Sprintf("%s → %s, paths %s, schedule %q", s.hostname(p.NodeID), p.RepoDisplay, strings.Join(p.Config.Paths, ","), p.Schedule), rc.ip)
	saved, _ := s.Store.BackupPlan(p.ID)
	writeJSON(w, 200, saved)
}

func (s *Server) planFor(w http.ResponseWriter, r *http.Request, rc *reqCtx) *store.BackupPlan {
	id, _ := strconv.ParseInt(r.PathValue("pid"), 10, 64)
	p, err := s.Store.BackupPlan(id)
	if err != nil || p == nil || !s.canBackup(rc.user, p.NodeID) {
		writeErr(w, 404, "no such backup plan")
		return nil
	}
	return p
}

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	p := s.planFor(w, r, rc)
	if p == nil {
		return
	}
	kind, title := "backup.run", "Backup "+p.Name
	if r.URL.Query().Get("check") == "1" {
		kind, title = "backup.check", "Verify backup "+p.Name
	}
	j, err := s.enqueuePlanJob(kind, p.ID, rc.user.Username, title)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, j)
}

func (s *Server) handleBackupSnapshots(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	p := s.planFor(w, r, rc)
	if p == nil {
		return
	}
	repo, err := s.planRepo(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, raw, err := s.nodeOp(r.Context(), p.NodeID, rc.user.Username, "backup.snapshots", map[string]any{"repo": repo}, 2*time.Minute)
	if err != nil {
		writeErr(w, 502, clip(err.Error(), 300))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

func (s *Server) handleBackupLs(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	p := s.planFor(w, r, rc)
	if p == nil {
		return
	}
	repo, err := s.planRepo(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	q := r.URL.Query()
	_, raw, err := s.nodeOp(r.Context(), p.NodeID, rc.user.Username, "backup.ls", map[string]any{"repo": repo, "snapshot": q.Get("snapshot"), "dir": q.Get("dir")}, 2*time.Minute)
	if err != nil {
		writeErr(w, 502, clip(err.Error(), 300))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

// handleBackupRestore: administrators only, with password or 2FA. Restoring
// onto another device sends this plan's repository credentials to it for
// that job, so it is audited as a cross-device restore.
func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	p := s.planFor(w, r, rc)
	if p == nil {
		return
	}
	var req struct {
		Snapshot string   `json:"snapshot"`
		Include  []string `json:"include"`
		Target   string   `json:"target"`
		Node     string   `json:"node"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Node == "" {
		req.Node = p.NodeID
	}
	if n, _ := s.Store.GetNode(req.Node); n == nil || !s.canBackup(rc.user, req.Node) {
		writeErr(w, 404, "no such device")
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	cross := ""
	if req.Node != p.NodeID {
		cross = " (cross-device: " + s.hostname(p.NodeID) + " → " + s.hostname(req.Node) + ")"
	}
	j, err := s.enqueuePlanJobArgs("backup.restore", planJobArgs{Plan: p.ID, Snapshot: req.Snapshot, Include: req.Include, Target: req.Target, Node: req.Node},
		rc.user.Username, fmt.Sprintf("Restore %s from %q into %s%s", clip(req.Snapshot, 8), p.Name, req.Target, cross))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.audit(rc.user.Username, "backup.restore", req.Node, "success", j.Title, rc.ip)
	writeJSON(w, 200, j)
}
