package store

import (
	"database/sql"
	"strings"
	"time"
)

type VulnScan struct {
	NodeID    string `json:"node_id"`
	At        int64  `json:"at"`
	Ecosystem string `json:"ecosystem"`
	Packages  int    `json:"packages"`
	Findings  int    `json:"findings"`
	Status    string `json:"status"` // ok | unsupported | failed
	Detail    string `json:"detail"`
}

type VulnFinding struct {
	NodeID    string   `json:"node_id"`
	Source    string   `json:"source"`
	Version   string   `json:"version"`
	VulnID    string   `json:"vuln_id"`
	CVEs      []string `json:"cves"`
	Severity  string   `json:"severity"`
	Score     float64  `json:"score"`
	Fixed     string   `json:"fixed"`
	Summary   string   `json:"summary"`
	Pkgs      []string `json:"pkgs"`
	FirstSeen int64    `json:"first_seen"`
	LastSeen  int64    `json:"last_seen"`
}

func (s *Store) SaveVulnScan(v VulnScan) error {
	_, err := s.db.Exec(`INSERT INTO vuln_scans(node_id,at,ecosystem,packages,findings,status,detail) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET at=excluded.at, ecosystem=excluded.ecosystem, packages=excluded.packages,
		findings=excluded.findings, status=excluded.status, detail=excluded.detail`, v.NodeID, v.At, v.Ecosystem, v.Packages, v.Findings, v.Status, v.Detail)
	return err
}

func (s *Store) VulnScans() ([]VulnScan, error) {
	rows, err := s.db.Query(`SELECT node_id,at,ecosystem,packages,findings,status,detail FROM vuln_scans`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnScan{}
	for rows.Next() {
		var v VulnScan
		if err := rows.Scan(&v.NodeID, &v.At, &v.Ecosystem, &v.Packages, &v.Findings, &v.Status, &v.Detail); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ReplaceVulnFindings stores a node's current findings, keeping the first
// time each was seen, and returns the ones that are new.
func (s *Store) ReplaceVulnFindings(node string, fs []VulnFinding, now time.Time) ([]VulnFinding, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	old := map[string]int64{}
	rows, err := tx.Query(`SELECT source, vuln_id, first_seen FROM vuln_findings WHERE node_id=?`, node)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var src, id string
		var fs int64
		rows.Scan(&src, &id, &fs)
		old[src+"\x00"+id] = fs
	}
	rows.Close()
	if _, err := tx.Exec(`DELETE FROM vuln_findings WHERE node_id=?`, node); err != nil {
		return nil, err
	}
	var fresh []VulnFinding
	for _, f := range fs {
		f.NodeID, f.LastSeen = node, now.Unix()
		if fs, ok := old[f.Source+"\x00"+f.VulnID]; ok {
			f.FirstSeen = fs
		} else {
			f.FirstSeen = now.Unix()
			fresh = append(fresh, f)
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO vuln_findings(node_id,source,version,vuln_id,cves,severity,score,fixed,summary,pkgs,first_seen,last_seen)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, node, f.Source, f.Version, f.VulnID, strings.Join(f.CVEs, " "), f.Severity, f.Score, f.Fixed, f.Summary,
			strings.Join(f.Pkgs, " "), f.FirstSeen, f.LastSeen); err != nil {
			return nil, err
		}
	}
	return fresh, tx.Commit()
}

func (s *Store) VulnFindings(node string) ([]VulnFinding, error) {
	q := `SELECT node_id,source,version,vuln_id,cves,severity,score,fixed,summary,pkgs,first_seen,last_seen FROM vuln_findings`
	args := []any{}
	if node != "" {
		q += ` WHERE node_id=?`
		args = append(args, node)
	}
	rows, err := s.db.Query(q+` ORDER BY score DESC, source`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnFinding{}
	for rows.Next() {
		var f VulnFinding
		var cves, pkgs string
		if err := rows.Scan(&f.NodeID, &f.Source, &f.Version, &f.VulnID, &cves, &f.Severity, &f.Score, &f.Fixed, &f.Summary, &pkgs, &f.FirstSeen, &f.LastSeen); err != nil {
			return nil, err
		}
		f.CVEs, f.Pkgs = strings.Fields(cves), strings.Fields(pkgs)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) DeleteVulnNode(node string) {
	s.db.Exec(`DELETE FROM vuln_findings WHERE node_id=?`, node)
	s.db.Exec(`DELETE FROM vuln_scans WHERE node_id=?`, node)
}

// OSVCached returns a cached OSV record younger than maxAge.
func (s *Store) OSVCached(id string, maxAge time.Duration) (string, bool) {
	var data string
	var at int64
	err := s.db.QueryRow(`SELECT data, fetched_at FROM osv_cache WHERE id=?`, id).Scan(&data, &at)
	if err == sql.ErrNoRows || err != nil || time.Since(time.Unix(at, 0)) > maxAge {
		return "", false
	}
	return data, true
}

func (s *Store) OSVPut(id, data string) {
	s.db.Exec(`INSERT OR REPLACE INTO osv_cache(id,data,fetched_at) VALUES(?,?,?)`, id, data, time.Now().Unix())
}

func (s *Store) OSVPurge(olderThan time.Duration) {
	s.db.Exec(`DELETE FROM osv_cache WHERE fetched_at < ?`, time.Now().Add(-olderThan).Unix())
}
