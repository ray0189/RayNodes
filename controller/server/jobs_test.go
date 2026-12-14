package server

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raynodes/raynodes/controller/store"
)

func waitJob(t *testing.T, s *Server, id int64, f func(*store.Job) bool) *store.Job {
	t.Helper()
	for i := 0; i < 300; i++ {
		j, _ := s.Store.GetJob(id)
		if j != nil && f(j) {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	j, _ := s.Store.GetJob(id)
	t.Fatalf("job never reached the expected state: %+v", j)
	return nil
}

func TestJobEngine(t *testing.T) {
	s := newTestServer(t)
	var runs atomic.Int32
	release := make(chan struct{})
	jobKinds["test.ok"] = jobKind{MaxAttempts: 1, Timeout: time.Minute, Run: func(ctx context.Context, s *Server, j store.Job, r jobReport) (string, error) {
		r(0.5, "half way, token=abc123secret")
		runs.Add(1)
		return "done", nil
	}}
	jobKinds["test.flaky"] = jobKind{MaxAttempts: 3, Timeout: time.Minute, Run: func(ctx context.Context, s *Server, j store.Job, r jobReport) (string, error) {
		if j.Attempts < 2 {
			return "", errors.New("transient")
		}
		return "ok on attempt 2", nil
	}}
	jobKinds["test.perm"] = jobKind{MaxAttempts: 5, Timeout: time.Minute, Run: func(context.Context, *Server, store.Job, jobReport) (string, error) {
		return "", permanent(errors.New("bad input"))
	}}
	jobKinds["test.block"] = jobKind{MaxAttempts: 1, Timeout: time.Minute, Run: func(ctx context.Context, s *Server, j store.Job, r jobReport) (string, error) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-release:
			return "released", nil
		}
	}}
	jobKinds["test.slow"] = jobKind{MaxAttempts: 1, Timeout: time.Second, Run: func(ctx context.Context, s *Server, j store.Job, r jobReport) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}}
	jobKinds["test.panic"] = jobKind{MaxAttempts: 3, Timeout: time.Minute, Run: func(context.Context, *Server, store.Job, jobReport) (string, error) {
		panic("boom")
	}}
	defer func() {
		for _, k := range []string{"test.ok", "test.flaky", "test.perm", "test.block", "test.slow", "test.panic"} {
			delete(jobKinds, k)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.RunJobs(ctx)
	time.Sleep(50 * time.Millisecond)

	ok, _ := s.enqueueJob("test.ok", "", "ok", "ann", nil)
	j := waitJob(t, s, ok.ID, func(j *store.Job) bool { return j.State == store.JobSucceeded })
	if j.Result != "done" || j.Progress != 1 || runs.Load() != 1 {
		t.Fatalf("%+v", j)
	}

	// Retries with backoff: make the retry due immediately.
	fl, _ := s.enqueueJob("test.flaky", "", "flaky", "ann", nil)
	j = waitJob(t, s, fl.ID, func(j *store.Job) bool { return j.State == store.JobQueued && j.Attempts == 1 })
	if !strings.Contains(j.Detail, "retrying") {
		t.Fatalf("%+v", j)
	}
	s.Store.DB().Exec(`UPDATE jobs SET run_after=0 WHERE id=?`, fl.ID)
	s.kickJobs()
	j = waitJob(t, s, fl.ID, func(j *store.Job) bool { return j.State == store.JobSucceeded })
	if j.Attempts != 2 {
		t.Fatalf("%+v", j)
	}

	pm, _ := s.enqueueJob("test.perm", "", "perm", "ann", nil)
	j = waitJob(t, s, pm.ID, func(j *store.Job) bool { return j.State == store.JobFailed })
	if j.Attempts != 1 || j.Detail != "bad input" {
		t.Fatalf("permanent error retried: %+v", j)
	}
	pn, _ := s.enqueueJob("test.panic", "", "panic", "ann", nil)
	if j := waitJob(t, s, pn.ID, func(j *store.Job) bool { return j.State == store.JobFailed }); j.Attempts != 1 {
		t.Fatalf("panic: %+v", j)
	}
	sl, _ := s.enqueueJob("test.slow", "", "slow", "ann", nil)
	if j := waitJob(t, s, sl.ID, func(j *store.Job) bool { return j.State == store.JobFailed }); !strings.Contains(j.Detail, "timed out") {
		t.Fatalf("timeout: %+v", j)
	}

	// Cancellation of a running job.
	bl, _ := s.enqueueJob("test.block", "", "block", "ann", nil)
	waitJob(t, s, bl.ID, func(j *store.Job) bool { return j.State == store.JobRunning })
	s.Store.FinishJob(bl.ID, store.JobCancelled, "cancelled", "", 0)
	s.jobs.mu.Lock()
	s.jobs.cancels[bl.ID]()
	s.jobs.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if j, _ := s.Store.GetJob(bl.ID); j.State != store.JobCancelled {
		t.Fatalf("cancel overwritten: %+v", j)
	}
	close(release)

	// Disabled module: refused at enqueue.
	jobKinds["test.mod"] = jobKind{Module: "security", Timeout: time.Minute, Run: jobKinds["test.ok"].Run}
	defer delete(jobKinds, "test.mod")
	s.setDisabledModules([]string{"security"})
	if _, err := s.enqueueJob("test.mod", "", "m", "ann", nil); err == nil {
		t.Fatal("job of disabled module queued")
	}
}

func TestJobRecoveryAfterRestart(t *testing.T) {
	s := newTestServer(t)
	now := time.Now().Unix()
	a := &store.Job{Kind: "x", Title: "retry me", MaxAttempts: 3, TimeoutSec: 60, CreatedBy: "ann", CreatedAt: now}
	b := &store.Job{Kind: "x", Title: "out of attempts", MaxAttempts: 1, TimeoutSec: 60, CreatedBy: "ann", CreatedAt: now}
	s.Store.CreateJob(a)
	s.Store.CreateJob(b)
	s.Store.ClaimJob(now)
	s.Store.ClaimJob(now)
	rq, fl, err := s.Store.RecoverJobs()
	if err != nil || rq != 1 || fl != 1 {
		t.Fatalf("%d %d %v", rq, fl, err)
	}
	ga, _ := s.Store.GetJob(a.ID)
	gb, _ := s.Store.GetJob(b.ID)
	if ga.State != store.JobQueued || gb.State != store.JobFailed || !strings.Contains(gb.Detail, "interrupted") {
		t.Fatalf("%+v %+v", ga, gb)
	}
}
