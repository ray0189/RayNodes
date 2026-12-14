package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

type updRun struct {
	NodeID        string `json:"node_id"`
	OK            bool
	Upgraded      int
	RebootPending bool `json:"reboot_pending"`
	Detail        string
}

func (e *env) rollout(sched map[string]any) (int64, []updRun, string) {
	e.t.Helper()
	var res struct {
		Schedules []struct{ ID int64 }
	}
	sched["password"] = adminPW
	if c := e.call("POST", "/api/update-schedules", sched, &res); c != 200 {
		e.t.Fatalf("save: %d", c)
	}
	id := res.Schedules[len(res.Schedules)-1].ID
	var job struct{ ID int64 }
	if c := e.call("POST", "/api/update-schedules/run", map[string]any{"id": id, "password": adminPW}, &job); c != 200 {
		e.t.Fatalf("run: %d", c)
	}
	var state, result, detail string
	waitFor(e.t, 15*time.Minute, "rollout", func() bool {
		var all []struct {
			ID                    int64
			State, Result, Detail string
		}
		e.call("GET", "/api/jobs", nil, &all)
		for _, j := range all {
			if j.ID == job.ID {
				state, result, detail = j.State, j.Result, j.Detail
			}
		}
		return state == "succeeded" || state == "failed"
	})
	var h struct{ History []updRun }
	e.call("GET", "/api/update-schedules", nil, &h)
	return id, h.History, state + ": " + result + detail
}

func TestUpdateRolloutStopsAtFirstFailure(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	locked, _ := e.node(ctx, "canary", ops.Policy{})
	second, _ := e.node(ctx, "prod-1", ops.Policy{AllowPackages: true})
	if c := e.call("POST", "/api/update-schedules", map[string]any{"name": "x", "nodes": []string{locked}, "reboot": "never"}, nil); c != 401 {
		t.Fatalf("save without password: %d", c)
	}
	if c := e.call("POST", "/api/update-schedules", map[string]any{"name": "x", "nodes": []string{locked}, "reboot": "always", "password": adminPW}, nil); c != 400 {
		t.Fatalf("invalid reboot policy accepted: %d", c)
	}
	_, hist, res := e.rollout(map[string]any{"name": "Weekly", "nodes": []string{locked, second}, "security_only": true, "reboot": "never", "enabled": true})
	if !strings.HasPrefix(res, "failed") || !strings.Contains(res, "stopped at canary") || !strings.Contains(res, "1 device(s) not updated") {
		t.Fatalf("%s", res)
	}
	if len(hist) != 1 || hist[0].NodeID != locked || hist[0].OK {
		t.Fatalf("second device was touched: %+v", hist)
	}
}

// Real apt-get on Ubuntu as root, reaching the Ubuntu archive. Opt-in.
func TestUpdateRolloutRealApt(t *testing.T) {
	if os.Getenv("RAYNODES_LIVE_APT") != "1" || runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("set RAYNODES_LIVE_APT=1 and run as root on a disposable Ubuntu/Debian system")
	}
	if _, err := exec.LookPath("apt-get"); err != nil {
		t.Skip("no apt-get")
	}
	flag := filepath.Join(t.TempDir(), "reboot-required")
	ops.RebootFlag = flag
	defer func() { ops.RebootFlag = "/var/run/reboot-required" }()
	os.WriteFile(flag, nil, 0o644)
	os.WriteFile(flag+".pkgs", []byte("linux-image-generic\n"), 0o644)
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	id, _ := e.node(ctx, "apt-box", ops.Policy{AllowPackages: true})
	_, hist, res := e.rollout(map[string]any{"name": "All", "nodes": []string{id}, "security_only": false, "reboot": "never"})
	t.Logf("%s", res)
	if !strings.HasPrefix(res, "succeeded") || len(hist) != 1 || !hist[0].OK || !hist[0].RebootPending {
		t.Fatalf("%+v", hist)
	}
	t.Logf("upgraded %d packages; %s", hist[0].Upgraded, hist[0].Detail)
	// A second run has nothing left to do.
	_, hist, _ = e.rollout(map[string]any{"name": "Again", "nodes": []string{id}, "security_only": false, "reboot": "never"})
	if hist[0].Upgraded != 0 {
		t.Fatalf("second run upgraded %d", hist[0].Upgraded)
	}
}
