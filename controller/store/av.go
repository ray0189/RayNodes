package store

import (
	"encoding/json"
	"time"
)

type AVPolicy struct {
	NodeID         string   `json:"node_id"`
	Paths          []string `json:"paths"`
	Schedule       string   `json:"schedule"`
	MaxFileMiB     int      `json:"max_file_mib"`
	AutoQuarantine bool     `json:"auto_quarantine"`
	UpdatedBy      string   `json:"updated_by"`
	UpdatedAt      int64    `json:"updated_at"`
}

type AVDetection struct {
	Path        string `json:"path"`
	Signature   string `json:"signature"`
	Quarantined string `json:"quarantined,omitempty"` // quarantine id
	Error       string `json:"error,omitempty"`
}

type AVScan struct {
	ID         int64         `json:"id"`
	NodeID     string        `json:"node_id"`
	At         int64         `json:"at"`
	Paths      []string      `json:"paths"`
	Status     string        `json:"status"` // clean | detected | failed
	Detections []AVDetection `json:"detections"`
	Detail     string        `json:"detail"`
	Seconds    int           `json:"seconds"`
}

func (s *Store) SaveAVPolicy(p AVPolicy) error {
	paths, _ := json.Marshal(p.Paths)
	_, err := s.db.Exec(`INSERT INTO av_policies(node_id,paths,schedule,max_file_mib,auto_quarantine,updated_by,updated_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET paths=excluded.paths, schedule=excluded.schedule, max_file_mib=excluded.max_file_mib,
		auto_quarantine=excluded.auto_quarantine, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		p.NodeID, string(paths), p.Schedule, p.MaxFileMiB, p.AutoQuarantine, p.UpdatedBy, time.Now().Unix())
	return err
}

func (s *Store) DeleteAVPolicy(node string) error {
	_, err := s.db.Exec(`DELETE FROM av_policies WHERE node_id=?`, node)
	return err
}

func (s *Store) AVPolicies() ([]AVPolicy, error) {
	rows, err := s.db.Query(`SELECT node_id,paths,schedule,max_file_mib,auto_quarantine,updated_by,updated_at FROM av_policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AVPolicy{}
	for rows.Next() {
		var p AVPolicy
		var paths string
		if err := rows.Scan(&p.NodeID, &paths, &p.Schedule, &p.MaxFileMiB, &p.AutoQuarantine, &p.UpdatedBy, &p.UpdatedAt); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(paths), &p.Paths)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) AVPolicy(node string) *AVPolicy {
	ps, _ := s.AVPolicies()
	for _, p := range ps {
		if p.NodeID == node {
			return &p
		}
	}
	return nil
}

func (s *Store) AddAVScan(sc AVScan) (int64, error) {
	paths, _ := json.Marshal(sc.Paths)
	det, _ := json.Marshal(sc.Detections)
	r, err := s.db.Exec(`INSERT INTO av_scans(node_id,at,paths,status,detections,detail,seconds) VALUES(?,?,?,?,?,?,?)`,
		sc.NodeID, sc.At, string(paths), sc.Status, string(det), sc.Detail, sc.Seconds)
	if err != nil {
		return 0, err
	}
	s.db.Exec(`DELETE FROM av_scans WHERE node_id=? AND id NOT IN (SELECT id FROM av_scans WHERE node_id=? ORDER BY at DESC LIMIT 100)`, sc.NodeID, sc.NodeID)
	return r.LastInsertId()
}

func (s *Store) AVScans(limit int) ([]AVScan, error) {
	rows, err := s.db.Query(`SELECT id,node_id,at,paths,status,detections,detail,seconds FROM av_scans ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AVScan{}
	for rows.Next() {
		var sc AVScan
		var paths, det string
		if err := rows.Scan(&sc.ID, &sc.NodeID, &sc.At, &paths, &sc.Status, &det, &sc.Detail, &sc.Seconds); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(paths), &sc.Paths)
		json.Unmarshal([]byte(det), &sc.Detections)
		out = append(out, sc)
	}
	return out, rows.Err()
}
