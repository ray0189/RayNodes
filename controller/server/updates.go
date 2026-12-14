package server

// Scheduled package updates (module "packages"). A schedule lists devices
// in rollout order. Each run is one job that, device by device, refreshes
// the package lists, upgrades (security updates only, or everything),
// checks whether a reboot is needed and, only if the schedule says so,
// reboots and waits for the device to come back. The first failure stops
// the rollout so a bad update doesn't reach every device. Runs are never
// retried automatically. Saving a schedule needs re-authentication: it
// authorises unattended upgrades and reboots.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	cron "github.com/robfig/cron/v3"
)

type updSched struct {
	mu   sync.Mutex
	cron *cron.Cron
}

func (s *Server) reloadUpdateSchedule() {
	s.updsched.mu.Lock()
	defer s.updsched.mu.Unlock()
	if s.updsched.cron != nil {
		s.updsched.cron.Stop()
	}
	c := cron.New(cron.WithParser(cronParser))
	us, _ := s.Store.UpdateSchedules()
	for _, u := range us {
		if !u.Enabled || u.Schedule == "" {
			continue
		}
		id := u.ID
		c.AddFunc(u.Schedule, func() {
			if !s.modOn("packages") {
				return
			}
			if _, err := s.enqueueRollout(id, "controller:schedule"); err != nil {
				s.audit("system", "updates.schedule", strconv.FormatInt(id, 10), "failure", err.Error(), "")
			}
		})
	}
	c.Start()
	s.updsched.cron = c
}

type rolloutArgs struct {
	Schedule int64 `json:"schedule"`
}

func (s *Server) enqueueRollout(id int64, actor string) (*store.Job, error) {
	u := s.Store.UpdateSchedule(id)
	if u == nil {
		return nil, errors.New("no such update schedule")
	}
	js, _ := s.Store.Jobs(maxQueued)
	for _, j := range js {
		var a rolloutArgs
		if j.Kind == "updates.rollout" && (j.State == store.JobQueued || j.State == store.JobRunning) && json.Unmarshal([]byte(j.Args), &a) == nil && a.Schedule == id {
			return nil, errors.New("this schedule is already running")
		}
	}
	node := ""
	if len(u.Nodes) > 0 {
		node = u.Nodes[0]
	}
	return s.enqueueJob("updates.rollout", node, "Updates: "+u.Name, actor, rolloutArgs{Schedule: id})
}

var (
	aptSummaryRE = regexp.MustCompile(`(?m)^(\d+) upgraded, (\d+) newly installed`)
	uuPkgsRE     = regexp.MustCompile(`(?m)^Packages that will be upgraded: (.*)$`)
)

// upgradedCount reads how many packages an upgrade changed from apt-get or
// unattended-upgrade output.
func upgradedCount(out string) int {
	n := 0
	for _, m := range aptSummaryRE.FindAllStringSubmatch(out, -1) {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		n = a + b
	}
	if n == 0 {
		for _, m := range uuPkgsRE.FindAllStringSubmatch(out, -1) {
			n += len(strings.Fields(m[1]))
		}
	}
	return n
}

// runUpgrade streams pkg.upgrade and returns the output's tail.
func (s *Server) runUpgrade(ctx context.Context, node, actor string, securityOnly bool) (string, error) {
	conn, _, err := s.nodeOp(ctx, node, actor, "pkg.upgrade", map[string]bool{"security_only": securityOnly}, 2*time.Minute)
	if err != nil {
		return "", err
	}
	return readTextStream(ctx, conn, 30*time.Minute, nil)
}

// readTextStream reads a command's text output until EOF and checks the
// final "[exit: …]" line. It returns the last 400 lines.
func readTextStream(ctx context.Context, conn interface {
	io.Reader
	Close() error
	SetReadDeadline(time.Time) error
}, idle time.Duration, line func(string)) (string, error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	var tail []string
	br := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(idle))
		l, err := br.ReadString('\n')
		if l != "" {
			l = strings.TrimRight(l, "\r\n")
			tail = append(tail, l)
			if len(tail) > 400 {
				tail = tail[len(tail)-400:]
			}
			if line != nil {
				line(l)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return strings.Join(tail, "\n"), errors.New("the device stopped responding")
		}
	}
	out := strings.Join(tail, "\n")
	for i := len(tail) - 1; i >= 0; i-- {
		if strings.HasPrefix(tail[i], "[exit: ") {
			if tail[i] == "[exit: 0]" {
				return out, nil
			}
			return out, fmt.Errorf("failed (%s)", strings.TrimSuffix(strings.TrimPrefix(tail[i], "[exit: "), "]"))
		}
	}
	return out, errors.New("ended without an exit status")
}

// waitReconnect waits for a device to drop its connection and come back.
func (s *Server) waitReconnect(ctx context.Context, node string, before any) error {
	deadline := time.Now().Add(20 * time.Minute)
	for time.Now().Before(deadline) {
		if ac := s.hub.get(node); ac != nil && any(ac) != before {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return errors.New("the device did not come back within 20 minutes of the reboot")
}

func (s *Server) updateNode(ctx context.Context, u *store.UpdateSchedule, node, actor string, report func(string)) store.UpdateRun {
	run := store.UpdateRun{NodeID: node, At: s.now().Unix(), ScheduleID: u.ID}
	fail := func(err error, out string) store.UpdateRun {
		run.Detail = clip(err.Error(), 300)
		if out != "" {
			run.Detail += "\n" + clip(lastLines(out, 15), 3000)
		}
		s.Store.AddUpdateRun(run)
		return run
	}
	if s.hub.get(node) == nil {
		return fail(errors.New("device is offline"), "")
	}
	report("refreshing package lists")
	if _, _, err := s.nodeOp(ctx, node, actor, "pkg.refresh", nil, 10*time.Minute); err != nil {
		return fail(fmt.Errorf("refresh: %w", err), "")
	}
	report("upgrading")
	out, err := s.runUpgrade(ctx, node, actor, u.SecurityOnly)
	if err != nil {
		return fail(err, out)
	}
	run.Upgraded = upgradedCount(out)
	_, raw, err := s.nodeOp(ctx, node, actor, "pkg.status", nil, time.Minute)
	var st struct {
		RebootRequired bool     `json:"reboot_required"`
		Packages       []string `json:"packages"`
	}
	if err == nil {
		json.Unmarshal(raw, &st)
	}
	run.RebootPending = st.RebootRequired
	if st.RebootRequired && u.Reboot == "if-required" {
		report("rebooting")
		before := any(s.hub.get(node))
		if _, _, err := s.nodeOp(ctx, node, actor, "power.reboot", nil, time.Minute); err != nil {
			return fail(fmt.Errorf("reboot: %w", err), "")
		}
		if err := s.waitReconnect(ctx, node, before); err != nil {
			return fail(err, "")
		}
		run.Rebooted, run.RebootPending = true, false
		s.audit(actor, "updates.reboot", node, "success", u.Name, "")
	}
	run.OK = true
	run.Detail = fmt.Sprintf("%d package(s) upgraded", run.Upgraded)
	if run.RebootPending {
		run.Detail += "; reboot required (" + clip(strings.Join(st.Packages, " "), 200) + ")"
	}
	s.Store.AddUpdateRun(run)
	return run
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func init() {
	jobKinds["updates.rollout"] = jobKind{Module: "packages", MaxAttempts: 1, Timeout: 12 * time.Hour,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			var a rolloutArgs
			json.Unmarshal([]byte(j.Args), &a)
			u := s.Store.UpdateSchedule(a.Schedule)
			if u == nil {
				return "", permanent(errors.New("the update schedule was deleted"))
			}
			actor := j.CreatedBy
			var done []string
			for i, node := range u.Nodes {
				host := s.hostname(node)
				r := s.updateNode(ctx, u, node, actor, func(d string) {
					report(float64(i)/float64(len(u.Nodes)), fmt.Sprintf("%s (%d of %d): %s", host, i+1, len(u.Nodes), d))
				})
				if !r.OK {
					s.raise(signal{Key: fmt.Sprintf("updates.failed:%d:%d", u.ID, s.now().Unix()), Open: true, Point: true, Severity: "warning", Nodes: []string{node},
						Title: fmt.Sprintf("Update rollout %q stopped at %s", u.Name, host), Message: firstLine(r.Detail)})
					msg := fmt.Sprintf("stopped at %s: %s", host, firstLine(r.Detail))
					if len(done) > 0 {
						msg += "; done: " + strings.Join(done, ", ")
					}
					if rest := len(u.Nodes) - i - 1; rest > 0 {
						msg += fmt.Sprintf("; %d device(s) not updated", rest)
					}
					return "", permanent(errors.New(msg))
				}
				done = append(done, fmt.Sprintf("%s (%s)", host, r.Detail))
			}
			return strings.Join(done, "; "), nil
		}}
}

func firstLine(s string) string { l, _, _ := strings.Cut(s, "\n"); return l }

func (s *Server) handleUpdateSchedules(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	us, _ := s.Store.UpdateSchedules()
	runs, _ := s.Store.UpdateRuns(500)
	vu := []store.UpdateSchedule{}
	for _, u := range us {
		ok := true
		for _, n := range u.Nodes {
			ok = ok && s.can(rc.user, n, protocol.CapPackages)
		}
		if ok {
			vu = append(vu, u)
		}
	}
	vr := []store.UpdateRun{}
	for _, run := range runs {
		if s.can(rc.user, run.NodeID, protocol.CapMonitor) {
			vr = append(vr, run)
		}
	}
	writeJSON(w, 200, map[string]any{"schedules": vu, "history": vr})
}

func (s *Server) handleUpdateSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.UpdateSchedule
		Delete bool `json:"delete"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	u := req.UpdateSchedule
	if !req.Delete {
		u.Name = strings.TrimSpace(u.Name)
		if u.Name == "" || len(u.Name) > 100 || len(u.Nodes) == 0 || len(u.Nodes) > 200 {
			writeErr(w, 400, "a name and 1-200 devices are required")
			return
		}
		seen := map[string]bool{}
		for _, n := range u.Nodes {
			if nd, err := s.Store.GetNode(n); err != nil || nd == nil || seen[n] {
				writeErr(w, 400, "unknown or repeated device")
				return
			}
			seen[n] = true
		}
		if u.Reboot != "never" && u.Reboot != "if-required" {
			writeErr(w, 400, "reboot must be never or if-required")
			return
		}
		if u.Schedule != "" {
			if _, err := cronParser.Parse(u.Schedule); err != nil {
				writeErr(w, 400, "invalid schedule")
				return
			}
		}
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	var err error
	if req.Delete {
		err = s.Store.DeleteUpdateSchedule(u.ID)
	} else {
		if u.ID != 0 && s.Store.UpdateSchedule(u.ID) == nil {
			writeErr(w, 404, "no such schedule")
			return
		}
		u.CreatedBy = rc.user.Username
		err = s.Store.SaveUpdateSchedule(&u)
	}
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(rc.user.Username, "updates.schedule.save", strconv.FormatInt(u.ID, 10), "success",
		fmt.Sprintf("%s: %d devices, schedule %q, security_only=%v, reboot=%s, delete=%v", u.Name, len(u.Nodes), u.Schedule, u.SecurityOnly, u.Reboot, req.Delete), rc.ip)
	s.reloadUpdateSchedule()
	s.handleUpdateSchedules(w, r, rc)
}

// handleUpdateRun starts a schedule's rollout now (admin, re-authenticated).
func (s *Server) handleUpdateRun(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		ID int64 `json:"id"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	j, err := s.enqueueRollout(req.ID, rc.user.Username)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, j)
}
