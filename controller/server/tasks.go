package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/store"
	"github.com/robfig/cron/v3"
)

var cronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)

type scheduler struct {
	mu   sync.Mutex
	cron *cron.Cron
}

// reloadTasks rebuilds the schedule from the database.
func (s *Server) reloadTasks() {
	s.sched.mu.Lock()
	defer s.sched.mu.Unlock()
	if s.sched.cron != nil {
		s.sched.cron.Stop()
	}
	c := cron.New(cron.WithParser(cronParser))
	ts, _ := s.Store.Tasks()
	for _, t := range ts {
		if !t.Enabled {
			continue
		}
		t := t
		c.AddFunc(t.Schedule, func() { s.runTask(context.Background(), t) })
	}
	c.Start()
	s.sched.cron = c
}

func (s *Server) stopTasks() {
	s.sched.mu.Lock()
	defer s.sched.mu.Unlock()
	if s.sched.cron != nil {
		s.sched.cron.Stop()
	}
}

func (s *Server) runTask(ctx context.Context, t store.Task) []execResult {
	start := s.now()
	res := s.runEverywhere(ctx, t.Nodes, "task:"+t.Name, t.Command, t.TimeoutSec, "scheduler")
	for _, r := range res {
		out := r.Output
		if len(out) > 64<<10 {
			out = out[len(out)-64<<10:]
		}
		s.Store.AddTaskRun(store.TaskRun{TaskID: t.ID, NodeID: r.Node, StartedAt: start.Unix(), DurationMs: r.DurationMs, ExitCode: r.ExitCode, Output: out, Error: r.Error})
	}
	return res
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ts, err := s.Store.Tasks()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if ts == nil {
		ts = []store.Task{}
	}
	writeJSON(w, 200, ts)
}

func (s *Server) handleSaveTask(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.Task
		confirm
		Delete bool `json:"delete"`
		RunNow bool `json:"run_now"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Delete {
		s.Store.DeleteTask(req.ID)
		s.reloadTasks()
		s.audit(rc.user.Username, "task.delete", strconv.FormatInt(req.ID, 10), "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if req.RunNow {
		ts, _ := s.Store.Tasks()
		for _, t := range ts {
			if t.ID == req.ID {
				if !s.reauth(w, rc, req.confirm) {
					return
				}
				s.audit(rc.user.Username, "task.run_now", t.Name, "success", "", rc.ip)
				writeJSON(w, 200, s.runTask(r.Context(), t))
				return
			}
		}
		writeErr(w, 404, "task not found")
		return
	}
	if _, err := cronParser.Parse(req.Schedule); err != nil {
		writeErr(w, 400, "invalid cron schedule: "+err.Error())
		return
	}
	if req.Name == "" || strings.TrimSpace(req.Command) == "" || len(req.Nodes) == 0 {
		writeErr(w, 400, "name, command and nodes are required")
		return
	}
	if req.TimeoutSec <= 0 || req.TimeoutSec > 3600 {
		req.TimeoutSec = 300
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	req.CreatedBy = rc.user.Username
	if err := s.Store.SaveTask(&req.Task); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.reloadTasks()
	s.audit(rc.user.Username, "task.save", req.Name, "success", req.Schedule+" "+truncate(req.Command, 300), rc.ip)
	writeJSON(w, 200, req.Task)
}

func (s *Server) handleTaskRuns(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	id, _ := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	rs, err := s.Store.TaskRuns(id, 100)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if rs == nil {
		rs = []store.TaskRun{}
	}
	writeJSON(w, 200, rs)
}

var _ = time.Now
