package server

// Background job engine. Long operations (scans, backups, transfers,
// deployments, updates) run as jobs: stored in the database, run by a
// bounded worker pool, with progress, cancellation, a hard timeout, retries
// with backoff, audit records, and recovery after a controller restart
// (a job that was running is retried if it has attempts left; runners must
// therefore be safe to run again).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/redact"
)

// jobReport lets a runner publish progress (0..1) and a short status line.
type jobReport func(progress float64, detail string)

type jobKind struct {
	Module      string // module that must be enabled ("" = core)
	Cap         string // capability the requester needs on the job's node
	MaxAttempts int
	Timeout     time.Duration
	Run         func(ctx context.Context, s *Server, j store.Job, report jobReport) (result string, err error)
}

var jobKinds = map[string]jobKind{}

const (
	jobWorkers   = 4
	maxQueued    = 500
	jobRetention = 30 * 24 * time.Hour
)

// errPermanent marks a failure that retrying cannot fix.
type errPermanent struct{ error }

func permanent(err error) error { return errPermanent{err} }

// finalErr reports errors a retry cannot change: permanent ones and
// refusals by node policy or permissions.
func finalErr(err error) bool {
	var p errPermanent
	if errors.As(err, &p) {
		return true
	}
	for _, r := range []string{"disabled by node policy", "outside the file roots", "insufficient permissions", "symbolic link race"} {
		if strings.Contains(err.Error(), r) {
			return true
		}
	}
	return false
}

type jobEngine struct {
	mu      sync.Mutex
	cancels map[int64]context.CancelFunc
	wake    chan struct{}
}

func (s *Server) RunJobs(ctx context.Context) {
	e := &s.jobs
	e.mu.Lock()
	if e.cancels == nil {
		e.cancels, e.wake = map[int64]context.CancelFunc{}, make(chan struct{}, 1)
	}
	e.mu.Unlock()
	if rq, fl, err := s.Store.RecoverJobs(); err == nil && rq+fl > 0 {
		s.audit("system", "jobs.recover", "", "success", fmt.Sprintf("%d requeued, %d failed after restart", rq, fl), "")
	}
	var wg sync.WaitGroup
	for i := 0; i < jobWorkers; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.jobWorker(ctx) }()
	}
	wg.Wait()
}

func (s *Server) kickJobs() {
	select {
	case s.jobs.wake <- struct{}{}:
	default:
	}
}

func (s *Server) jobWorker(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		for ctx.Err() == nil {
			j, err := s.Store.ClaimJob(time.Now().Unix())
			if err != nil || j == nil {
				break
			}
			s.runJob(ctx, *j)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.jobs.wake:
		}
	}
}

func (s *Server) runJob(parent context.Context, j store.Job) {
	k, ok := jobKinds[j.Kind]
	if !ok || (k.Module != "" && !s.modOn(k.Module)) {
		s.Store.FinishJob(j.ID, store.JobFailed, "this kind of job is not available (module disabled?)", "", 0)
		return
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(j.TimeoutSec)*time.Second)
	defer cancel()
	s.jobs.mu.Lock()
	s.jobs.cancels[j.ID] = cancel
	s.jobs.mu.Unlock()
	defer func() {
		s.jobs.mu.Lock()
		delete(s.jobs.cancels, j.ID)
		s.jobs.mu.Unlock()
	}()
	var last time.Time
	report := func(p float64, d string) {
		if p < 0 {
			p = 0
		} else if p > 1 {
			p = 1
		}
		if time.Since(last) < 500*time.Millisecond && p < 1 {
			return // bound database writes
		}
		last = time.Now()
		s.Store.JobProgress(j.ID, p, clip(redact.String(d), 300))
	}
	var res string
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = permanent(fmt.Errorf("internal error: %v", r))
			}
		}()
		res, err = k.Run(ctx, s, j, report)
		return
	}()
	if parent.Err() != nil {
		return // controller stopping: left "running", recovered at next start
	}
	cur, _ := s.Store.GetJob(j.ID)
	if cur != nil && cur.State == store.JobCancelled {
		return
	}
	switch {
	case err == nil:
		s.Store.FinishJob(j.ID, store.JobSucceeded, "", clip(res, 4000), 0)
		s.audit(j.CreatedBy, "job."+j.Kind, j.NodeID, "success", j.Title, "")
		return
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		err = fmt.Errorf("timed out after %s", time.Duration(j.TimeoutSec)*time.Second)
	}
	msg := clip(redact.String(err.Error()), 300)
	if !finalErr(err) && j.Attempts < j.MaxAttempts {
		base := s.cfg.JobRetryBase
		if base <= 0 {
			base = 15 * time.Second
		}
		backoff := time.Duration(1<<min(j.Attempts, 6)) * base
		s.Store.FinishJob(j.ID, "", fmt.Sprintf("attempt %d failed (%s); retrying in %s", j.Attempts, msg, backoff), "", time.Now().Add(backoff).Unix())
		return
	}
	s.Store.FinishJob(j.ID, store.JobFailed, msg, "", 0)
	s.audit(j.CreatedBy, "job."+j.Kind, j.NodeID, "failure", j.Title+": "+msg, "")
}

// enqueueJob validates and stores a job; the caller has checked permissions.
func (s *Server) enqueueJob(kind, node, title, actor string, args any) (*store.Job, error) {
	k, ok := jobKinds[kind]
	if !ok {
		return nil, errors.New("unknown job kind")
	}
	if k.Module != "" && !s.modOn(k.Module) {
		return nil, errors.New("the " + k.Module + " module is disabled")
	}
	if js, _ := s.Store.Jobs(maxQueued + 1); countActive(js) >= maxQueued {
		return nil, errors.New("too many queued jobs")
	}
	raw, _ := json.Marshal(args)
	j := &store.Job{Kind: kind, NodeID: node, Title: clip(title, 200), Args: string(raw), MaxAttempts: max(k.MaxAttempts, 1),
		TimeoutSec: int(k.Timeout / time.Second), CreatedBy: actor, CreatedAt: time.Now().Unix()}
	if err := s.Store.CreateJob(j); err != nil {
		return nil, err
	}
	s.audit(actor, "job.queue", node, "success", kind+": "+j.Title, "")
	if s.jobs.wake != nil {
		s.kickJobs()
	}
	return j, nil
}

func countActive(js []store.Job) int {
	n := 0
	for _, j := range js {
		if j.State == store.JobQueued || j.State == store.JobRunning {
			n++
		}
	}
	return n
}

func (s *Server) canSeeJob(u *store.User, j store.Job) bool {
	if u.Role == "admin" || j.CreatedBy == u.Username {
		return true
	}
	return j.NodeID != "" && s.can(u, j.NodeID, "monitor")
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	js, err := s.Store.Jobs(300)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	out := []store.Job{}
	for _, j := range js {
		if s.canSeeJob(rc.user, j) {
			out = append(out, j)
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleJobCancel(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	id, _ := strconv.ParseInt(r.PathValue("jid"), 10, 64)
	j, err := s.Store.GetJob(id)
	if err != nil || j == nil || !s.canSeeJob(rc.user, *j) {
		writeErr(w, 404, "not found")
		return
	}
	if rc.user.Role != "admin" && j.CreatedBy != rc.user.Username {
		writeErr(w, 403, "only the requester or an administrator can cancel this job")
		return
	}
	if j.State != store.JobQueued && j.State != store.JobRunning {
		writeErr(w, 409, "the job has already finished")
		return
	}
	s.Store.FinishJob(id, store.JobCancelled, "cancelled by "+rc.user.Username, "", 0)
	s.jobs.mu.Lock()
	if c := s.jobs.cancels[id]; c != nil {
		c()
	}
	s.jobs.mu.Unlock()
	s.audit(rc.user.Username, "job.cancel", j.NodeID, "success", j.Title, rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleJobStart queues a job of a kind users may start directly.
func (s *Server) handleJobStart(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Kind string `json:"kind"`
		Node string `json:"node"`
	}
	if !decode(w, r, &req) {
		return
	}
	k, ok := jobKinds[req.Kind]
	if !ok || k.Cap == "" {
		writeErr(w, 400, "unknown job kind")
		return
	}
	n, _ := s.Store.GetNode(req.Node)
	if n == nil || !s.can(rc.user, req.Node, k.Cap) {
		writeErr(w, 404, "no such device")
		return
	}
	j, err := s.enqueueJob(req.Kind, req.Node, jobTitle(req.Kind, n.Hostname), rc.user.Username, nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, j)
}

func jobTitle(kind, host string) string {
	switch kind {
	case "security.scan":
		return "File integrity scan of " + host
	}
	return kind + " on " + host
}

func init() {
	// On-demand file integrity scan: the first real job kind. Re-running a
	// scan is harmless (it compares against the stored baseline).
	jobKinds["security.scan"] = jobKind{Module: "security", Cap: "monitor", MaxAttempts: 3, Timeout: 5 * time.Minute,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			n, _ := s.Store.GetNode(j.NodeID)
			if n == nil {
				return "", permanent(errors.New("device no longer exists"))
			}
			report(0.1, "asking "+n.Hostname+" to hash watched files")
			before, _ := s.Store.CountSecurityEvents(j.NodeID, "fim.", 0)
			if err := s.collectFIMErr(ctx, j.NodeID, n.Hostname); err != nil {
				return "", err
			}
			after, _ := s.Store.CountSecurityEvents(j.NodeID, "fim.", 0)
			return fmt.Sprintf("%d new file-integrity events", after-before), nil
		}}
}
