package integration

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/agentcore"
	"github.com/raynodes/raynodes/controller/server"
)

type seriesResp struct {
	Tier   string
	Step   int64
	TS     []int64
	Series map[string][]*float64
}

func (e *env) series(id, keys string, rng int) seriesResp {
	var r seriesResp
	e.call("GET", "/api/nodes/"+id+"/series?keys="+keys+"&range="+itoa(rng), nil, &r)
	return r
}

func itoa(n int) string   { return strconv.Itoa(n) }
func fmtInt(n int) string { return strconv.Itoa(n) }

func waitFor(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestMetricsBackfillLiveAndRollups(t *testing.T) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("detailed collectors need Linux /proc")
	}
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, id := e.enrolNode(ctx)
	px := newProxy(t, strings.TrimPrefix(e.ts.URL, "http://"))
	cfg.ControllerURL = "http://" + px.addr
	cfg.MetricsInterval = 2 * time.Second
	cfg.OfflineSampleEvery = 2 * time.Second
	go agentcore.Run(ctx, cfg)
	e.waitOnline(id, true)

	waitFor(t, 15*time.Second, "series stored", func() bool {
		r := e.series(id, "cpu,mem.pct", 300)
		return r.Tier == "raw" && len(r.TS) >= 2 && r.Series["mem.pct"] != nil
	})

	// Outage: the agent keeps collecting and spools to disk.
	outStart := time.Now().Unix()
	px.down.Store(true)
	px.cutAll()
	e.waitOnline(id, false)
	time.Sleep(14 * time.Second)
	if _, err := os.Stat(cfg.StateDir + "/spool.jsonl"); err != nil {
		t.Fatal("no spool written during outage")
	}
	outEnd := time.Now().Unix()
	px.down.Store(false)
	e.waitOnline(id, true)

	waitFor(t, 20*time.Second, "backfilled samples from the outage", func() bool {
		r := e.series(id, "cpu", 300)
		n := 0
		for _, ts := range r.TS {
			if ts >= outStart+3 && ts <= outEnd-3 {
				n++
			}
		}
		return n >= 2
	})
	waitFor(t, 10*time.Second, "spool cleared after acknowledgement", func() bool {
		_, err := os.Stat(cfg.StateDir + "/spool.jsonl")
		return os.IsNotExist(err)
	})

	// Live mode: polling /live switches the agent to 1 s samples.
	var since int64
	var stamps []int64
	waitFor(t, 15*time.Second, "1 s live samples", func() bool {
		var l struct {
			Supported bool
			Samples   []struct{ TS int64 }
		}
		e.call("GET", "/api/nodes/"+id+"/live?since="+fmtInt(int(since)), nil, &l)
		for _, s := range l.Samples {
			stamps = append(stamps, s.TS)
			since = s.TS
		}
		if len(stamps) < 4 {
			return false
		}
		last := stamps[len(stamps)-3:]
		return last[1]-last[0] < 1600 && last[2]-last[1] < 1600
	})

	// Rollups: the 1 m tier is produced and served for longer ranges.
	e.srv.RollupOnce(time.Now().Add(5 * time.Minute))
	r := e.series(id, "cpu,mem.pct", 7*3600)
	if r.Tier != "1m" || len(r.TS) == 0 || r.Series["mem.pct"][len(r.TS)-1] == nil {
		t.Fatalf("1m tier: %+v", r)
	}
	// Idempotent.
	e.srv.RollupOnce(time.Now().Add(5 * time.Minute))
	if r2 := e.series(id, "cpu", 7*3600); len(r2.TS) != len(r.TS) {
		t.Fatal("rollup not idempotent")
	}
}

// A new agent connected to a controller without metrics2 falls back to the
// legacy stream (backwards compatibility).
func TestMetricsFallbackToLegacyController(t *testing.T) {
	e := newEnvCfg(t, func(c *server.Config) { c.LegacyMetricsOnly = true })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, id := e.enrolNode(ctx)
	cfg.MetricsInterval = 2 * time.Second
	go agentcore.Run(ctx, cfg)
	e.waitOnline(id, true) // waitOnline requires metrics to be present
}
