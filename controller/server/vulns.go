package server

// Vulnerability matching (opt-in module "vulns"): each device's package
// inventory is matched against OSV.dev. Inventories come from devices and
// are treated as untrusted: names and versions are validated, counts are
// bounded, and only those values (plus the distribution release) are sent.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/controller/vulns"
	"github.com/raynodes/raynodes/protocol"
)

const vulnScanEvery = 24 * time.Hour

func (s *Server) osv() *vulns.Client { return vulns.New(s.cfg.OSVURL) }

// osvRecord fetches a record, from a one-day cache when possible.
func (s *Server) osvRecord(ctx context.Context, c *vulns.Client, id string) (*vulns.Vuln, error) {
	if raw, ok := s.Store.OSVCached(id, 24*time.Hour); ok {
		var v vulns.Vuln
		if json.Unmarshal([]byte(raw), &v) == nil && v.ID == id {
			return &v, nil
		}
	}
	v, err := c.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	v.Details = clip(v.Details, 2000)
	b, _ := json.Marshal(v)
	s.Store.OSVPut(id, string(b))
	return v, nil
}

func summaryOf(v *vulns.Vuln) string {
	t := strings.TrimSpace(v.Summary)
	if t == "" {
		t, _, _ = strings.Cut(strings.TrimSpace(v.Details), "\n")
	}
	return clip(t, 300)
}

func (s *Server) scanVulns(ctx context.Context, node string, report jobReport) (string, error) {
	report(0.05, "reading the package list")
	_, raw, err := s.nodeOp(ctx, node, "controller:vulns", "pkg.inventory", nil, 2*time.Minute)
	if err != nil {
		return "", err
	}
	var inv ops.Inventory
	if json.Unmarshal(raw, &inv) != nil || len(inv.Packages) > 20000 {
		return "", permanent(errors.New("invalid inventory from the device"))
	}
	eco := vulns.Ecosystem(inv.OSID, inv.OSVersion, inv.OSPretty)
	scan := store.VulnScan{NodeID: node, At: s.now().Unix(), Ecosystem: eco, Packages: len(inv.Packages), Status: "ok"}
	if eco == "" || inv.Manager == "" {
		scan.Status, scan.Detail = "unsupported", clip(fmt.Sprintf("%s %s is not supported (Debian, Ubuntu and Alpine are)", inv.OSID, inv.OSVersion), 200)
		s.Store.SaveVulnScan(scan)
		s.Store.ReplaceVulnFindings(node, nil, s.now())
		return scan.Detail, nil
	}
	// One query per source package and version; binaries listed with it.
	type key struct{ name, ver string }
	bins := map[key][]string{}
	var qs []vulns.Query
	for _, p := range inv.Packages {
		if !vulns.ValidPkg(p.Source, p.SourceVersion) || !vulns.ValidPkg(p.Name, p.Version) {
			continue
		}
		k := key{p.Source, p.SourceVersion}
		if _, ok := bins[k]; !ok {
			qs = append(qs, vulns.Query{Name: k.name, Version: k.ver})
		}
		if len(bins[k]) < 50 {
			bins[k] = append(bins[k], p.Name)
		}
	}
	report(0.15, fmt.Sprintf("matching %d source packages", len(qs)))
	c := s.osv()
	ids, err := c.QueryBatch(ctx, eco, qs)
	if err != nil {
		return "", err
	}
	total := 0
	for _, l := range ids {
		total += len(l)
	}
	var out []store.VulnFinding
	done := 0
	for i, l := range ids {
		for _, id := range l {
			v, err := s.osvRecord(ctx, c, id)
			if err != nil {
				return "", err
			}
			done++
			if done%25 == 0 {
				report(0.2+0.75*float64(done)/float64(max(total, 1)), fmt.Sprintf("%d of %d advisories", done, total))
			}
			lvl, score := v.Rate()
			out = append(out, store.VulnFinding{Source: qs[i].Name, Version: qs[i].Version, VulnID: id, CVEs: v.CVEs(),
				Severity: lvl, Score: score, Fixed: v.Fixed(eco, qs[i].Name), Summary: summaryOf(v), Pkgs: bins[key{qs[i].Name, qs[i].Version}]})
		}
	}
	fresh, err := s.Store.ReplaceVulnFindings(node, out, s.now())
	if err != nil {
		return "", err
	}
	scan.Findings = len(out)
	s.Store.SaveVulnScan(scan)
	counts := map[string]int{}
	fixable := 0
	for _, f := range out {
		counts[f.Severity]++
		if f.Fixed != "" {
			fixable++
		}
	}
	var serious []string
	for _, f := range fresh {
		if f.Severity == "critical" || f.Severity == "high" {
			serious = append(serious, fmt.Sprintf("%s in %s %s", strings.Join(append(f.CVEs, f.VulnID)[:1], ""), f.Source, f.Version))
		}
	}
	if len(serious) > 0 {
		sort.Strings(serious)
		msg := strings.Join(serious[:min(len(serious), 10)], "; ")
		if len(serious) > 10 {
			msg += fmt.Sprintf(" and %d more", len(serious)-10)
		}
		s.raise(signal{Key: fmt.Sprintf("security.vulns:%s:%d", node, s.now().Unix()), Open: true, Point: true, Severity: "warning", Nodes: []string{node},
			Title: fmt.Sprintf("%d new high or critical vulnerabilities on %s", len(serious), s.hostname(node)), Message: msg})
	}
	return fmt.Sprintf("%d packages, %d advisories (%d critical, %d high, %d medium, %d low, %d unrated); %d have a fixed version; %d new",
		len(inv.Packages), len(out), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["unknown"], fixable, len(fresh)), nil
}

func init() {
	jobKinds["vulns.scan"] = jobKind{Module: "vulns", MaxAttempts: 3, Timeout: 30 * time.Minute,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			return s.scanVulns(ctx, j.NodeID, report)
		}}
}

func (s *Server) enqueueVulnScan(node, actor string) (*store.Job, error) {
	js, _ := s.Store.Jobs(maxQueued)
	for _, j := range js {
		if j.Kind == "vulns.scan" && j.NodeID == node && (j.State == store.JobQueued || j.State == store.JobRunning) {
			return nil, errors.New("a scan of this device is already queued or running")
		}
	}
	return s.enqueueJob("vulns.scan", node, "Vulnerability scan of "+s.hostname(node), actor, map[string]string{})
}

// RunVulns scans every online device once a day while the module is on.
func (s *Server) RunVulns(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !s.modOn("vulns") {
			continue
		}
		last := map[string]int64{}
		if scans, err := s.Store.VulnScans(); err == nil {
			for _, sc := range scans {
				last[sc.NodeID] = sc.At
			}
		}
		nodes, _ := s.Store.ListNodes()
		for _, n := range nodes {
			if n.Status != "active" || s.hub.get(n.ID) == nil || time.Since(time.Unix(last[n.ID], 0)) < vulnScanEvery {
				continue
			}
			s.enqueueVulnScan(n.ID, "controller:schedule")
		}
		s.Store.OSVPurge(7 * 24 * time.Hour)
	}
}

func (s *Server) handleVulns(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	node := r.URL.Query().Get("node")
	scans, err := s.Store.VulnScans()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	fs, err := s.Store.VulnFindings(node)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	visScans := []store.VulnScan{}
	for _, sc := range scans {
		if s.can(rc.user, sc.NodeID, protocol.CapMonitor) {
			visScans = append(visScans, sc)
		}
	}
	visF := []store.VulnFinding{}
	for _, f := range fs {
		if s.can(rc.user, f.NodeID, protocol.CapMonitor) {
			visF = append(visF, f)
		}
	}
	writeJSON(w, 200, map[string]any{"scans": visScans, "findings": visF})
}

func (s *Server) handleVulnScan(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Node string `json:"node"`
	}
	if !decode(w, r, &req) {
		return
	}
	nodes, _ := s.Store.ListNodes()
	var jobs []*store.Job
	var errs []string
	for _, n := range nodes {
		if (req.Node != "" && n.ID != req.Node) || n.Status != "active" || !s.can(rc.user, n.ID, protocol.CapMonitor) {
			continue
		}
		j, err := s.enqueueVulnScan(n.ID, rc.user.Username)
		if err != nil {
			errs = append(errs, n.Hostname+": "+err.Error())
			continue
		}
		jobs = append(jobs, j)
	}
	if len(jobs) == 0 {
		writeErr(w, 400, "nothing to scan"+strings.TrimSuffix(": "+strings.Join(errs, "; "), ": "))
		return
	}
	writeJSON(w, 200, jobs)
}
