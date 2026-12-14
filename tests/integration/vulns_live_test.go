package integration

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

// Live check against the real OSV.dev with this machine's own package
// database. Opt-in (RAYNODES_LIVE_OSV=1) so CI never calls outside services.
func TestVulnScanLiveOSV(t *testing.T) {
	if os.Getenv("RAYNODES_LIVE_OSV") != "1" {
		t.Skip("set RAYNODES_LIVE_OSV=1")
	}
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	id, _ := e.node(ctx, "live", ops.Policy{})
	e.enableModules("vulns")
	e.call("POST", "/api/vulns/scan", map[string]string{"node": id}, nil)
	var res struct {
		Scans []struct {
			Status, Ecosystem, Detail string
			Packages, Findings        int
		}
		Findings []struct {
			Source, Version, VulnID, Severity, Fixed string
			CVEs                                     []string
			Score                                    float64
		}
	}
	waitFor(t, 10*time.Minute, "live scan", func() bool { e.call("GET", "/api/vulns", nil, &res); return len(res.Scans) == 1 })
	s := res.Scans[0]
	t.Logf("%s: %d packages, %d advisories", s.Ecosystem, s.Packages, s.Findings)
	if s.Status != "ok" || s.Packages < 50 {
		t.Fatalf("%+v", s)
	}
	sev := map[string]int{}
	fix := 0
	for _, f := range res.Findings {
		sev[f.Severity]++
		if f.Fixed != "" {
			fix++
		}
	}
	t.Logf("by severity %v; %d with a fixed version", sev, fix)
	for _, f := range res.Findings[:min(5, len(res.Findings))] {
		t.Logf("  %s %.1f %s %s %v fixed=%q", f.Severity, f.Score, f.Source, f.Version, f.CVEs, f.Fixed)
	}
}
