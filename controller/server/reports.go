package server

// Fleet report: one row per device the user may monitor, with agent,
// certificate, vulnerability, backup and update state, as CSV or JSON.
// CSV cells that a spreadsheet would treat as a formula are neutralised.

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/protocol"
)

type fleetRow struct {
	Hostname      string `json:"hostname"`
	NodeID        string `json:"node_id"`
	Status        string `json:"status"`
	Online        bool   `json:"online"`
	LastSeen      string `json:"last_seen"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Agent         string `json:"agent_version"`
	CertExpires   string `json:"cert_expires"`
	VulnCritical  int    `json:"vulns_critical"`
	VulnHigh      int    `json:"vulns_high"`
	VulnOther     int    `json:"vulns_other"`
	VulnScanned   string `json:"vulns_scanned"`
	BackupPlans   int    `json:"backup_plans"`
	LastBackupOK  string `json:"last_backup_ok"`
	BackupFailing bool   `json:"backup_failing"`
	LastUpdate    string `json:"last_update"`
	RebootPending bool   `json:"reboot_pending"`
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *Server) fleetRows(rc *reqCtx) []fleetRow {
	nodes, _ := s.Store.ListNodes()
	scans, _ := s.Store.VulnScans()
	plans, _ := s.Store.BackupPlans()
	runs, _ := s.Store.UpdateRuns(5000)
	rows := []fleetRow{}
	for _, n := range nodes {
		if n.Status == "pending" || !s.can(rc.user, n.ID, protocol.CapMonitor) {
			continue
		}
		r := fleetRow{Hostname: n.Hostname, NodeID: n.ID, Status: n.Status, Online: s.hub.get(n.ID) != nil, OS: n.OS, Arch: n.Arch, Agent: n.AgentVersion, CertExpires: ts(n.CertNotAfter)}
		if n.LastSeen != nil {
			r.LastSeen = ts(*n.LastSeen)
		}
		for _, sc := range scans {
			if sc.NodeID == n.ID {
				r.VulnScanned = ts(time.Unix(sc.At, 0))
			}
		}
		fs, _ := s.Store.VulnFindings(n.ID)
		for _, f := range fs {
			switch f.Severity {
			case "critical":
				r.VulnCritical++
			case "high":
				r.VulnHigh++
			default:
				r.VulnOther++
			}
		}
		var lastOK int64
		for _, p := range plans {
			if p.NodeID != n.ID || !p.Enabled {
				continue
			}
			r.BackupPlans++
			if p.LastOKAt != nil && *p.LastOKAt > lastOK {
				lastOK = *p.LastOKAt
			}
			if p.LastStatus == "failed" {
				r.BackupFailing = true
			}
		}
		if lastOK > 0 {
			r.LastBackupOK = ts(time.Unix(lastOK, 0))
		}
		var lastRun int64 // runs are newest first
		for _, u := range runs {
			if u.NodeID == n.ID && u.At > lastRun {
				lastRun = u.At
				r.LastUpdate = ts(time.Unix(u.At, 0))
				r.RebootPending = u.RebootPending && !u.Rebooted
			}
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Hostname < rows[j].Hostname })
	return rows
}

// csvSafe stops spreadsheets from running a cell as a formula.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) handleFleetReport(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	rows := s.fleetRows(rc)
	s.audit(rc.user.Username, "report.fleet", "", "success", fmt.Sprintf("%d devices", len(rows)), rc.ip)
	if r.URL.Query().Get("format") != "csv" {
		writeJSON(w, 200, rows)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="raynodes-fleet-%s.csv"`, s.now().UTC().Format("2006-01-02")))
	cw := csv.NewWriter(w)
	cw.Write([]string{"hostname", "node_id", "status", "online", "last_seen", "os", "arch", "agent_version", "cert_expires", "vulns_critical", "vulns_high", "vulns_other", "vulns_scanned", "backup_plans", "last_backup_ok", "backup_failing", "last_update", "reboot_pending"})
	b := strconv.FormatBool
	for _, x := range rows {
		rec := []string{x.Hostname, x.NodeID, x.Status, b(x.Online), x.LastSeen, x.OS, x.Arch, x.Agent, x.CertExpires,
			strconv.Itoa(x.VulnCritical), strconv.Itoa(x.VulnHigh), strconv.Itoa(x.VulnOther), x.VulnScanned,
			strconv.Itoa(x.BackupPlans), x.LastBackupOK, b(x.BackupFailing), x.LastUpdate, b(x.RebootPending)}
		for i := range rec {
			rec[i] = csvSafe(rec[i])
		}
		cw.Write(rec)
	}
	cw.Flush()
}
