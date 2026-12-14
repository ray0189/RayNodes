package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

type BackupKeep struct {
	Last    int `json:"last,omitempty"`
	Daily   int `json:"daily,omitempty"`
	Weekly  int `json:"weekly,omitempty"`
	Monthly int `json:"monthly,omitempty"`
	Yearly  int `json:"yearly,omitempty"`
}

func (k BackupKeep) Any() bool { return k.Last+k.Daily+k.Weekly+k.Monthly+k.Yearly > 0 }

type BackupConfig struct {
	Paths       []string     `json:"paths"`
	Excludes    []string     `json:"excludes,omitempty"`
	Keep        BackupKeep   `json:"keep"`
	AppendOnly  bool         `json:"append_only"`
	LimitUpKiB  int          `json:"limit_upload_kib,omitempty"`
	Compression string       `json:"compression,omitempty"`
	CheckPct    int          `json:"check_read_percent,omitempty"`
	Dumps       []ops.DBDump `json:"dumps,omitempty"`
}

type BackupPlan struct {
	ID           int64        `json:"id"`
	Name         string       `json:"name"`
	NodeID       string       `json:"node_id"`
	RepoDisplay  string       `json:"repository"`
	RepoSealed   string       `json:"-"`
	Config       BackupConfig `json:"config"`
	Schedule     string       `json:"schedule"`
	Enabled      bool         `json:"enabled"`
	CreatedBy    string       `json:"created_by"`
	CreatedAt    int64        `json:"created_at"`
	LastRunAt    *int64       `json:"last_run_at"`
	LastOKAt     *int64       `json:"last_ok_at"`
	LastStatus   string       `json:"last_status"`
	LastSnapshot string       `json:"last_snapshot"`
	LastDetail   string       `json:"last_detail"`
}

const planCols = `id,name,node_id,repo_display,repo_sealed,config,schedule,enabled,created_by,created_at,last_run_at,last_ok_at,last_status,last_snapshot,last_detail`

func scanPlan(sc interface{ Scan(...any) error }) (BackupPlan, error) {
	var p BackupPlan
	var cfg string
	err := sc.Scan(&p.ID, &p.Name, &p.NodeID, &p.RepoDisplay, &p.RepoSealed, &cfg, &p.Schedule, &p.Enabled, &p.CreatedBy, &p.CreatedAt, &p.LastRunAt, &p.LastOKAt, &p.LastStatus, &p.LastSnapshot, &p.LastDetail)
	if err == nil {
		json.Unmarshal([]byte(cfg), &p.Config)
	}
	return p, err
}

func (s *Store) BackupPlans() ([]BackupPlan, error) {
	rows, err := s.db.Query(`SELECT ` + planCols + ` FROM backup_plans ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupPlan{}
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) BackupPlan(id int64) (*BackupPlan, error) {
	p, err := scanPlan(s.db.QueryRow(`SELECT `+planCols+` FROM backup_plans WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

func (s *Store) SaveBackupPlan(p *BackupPlan) error {
	cfg, _ := json.Marshal(p.Config)
	if p.ID == 0 {
		r, err := s.db.Exec(`INSERT INTO backup_plans(name,node_id,repo_display,repo_sealed,config,schedule,enabled,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			p.Name, p.NodeID, p.RepoDisplay, p.RepoSealed, string(cfg), p.Schedule, p.Enabled, p.CreatedBy, time.Now().Unix())
		if err == nil {
			p.ID, _ = r.LastInsertId()
		}
		return err
	}
	_, err := s.db.Exec(`UPDATE backup_plans SET name=?,repo_display=?,repo_sealed=?,config=?,schedule=?,enabled=? WHERE id=?`,
		p.Name, p.RepoDisplay, p.RepoSealed, string(cfg), p.Schedule, p.Enabled, p.ID)
	return err
}

func (s *Store) DeleteBackupPlan(id int64) error {
	_, err := s.db.Exec(`DELETE FROM backup_plans WHERE id=?`, id)
	return err
}

func (s *Store) BackupPlanResult(id int64, ok bool, status, snapshot, detail string) error {
	now := time.Now().Unix()
	if ok {
		_, err := s.db.Exec(`UPDATE backup_plans SET last_run_at=?, last_ok_at=?, last_status=?, last_snapshot=?, last_detail=? WHERE id=?`, now, now, status, snapshot, detail, id)
		return err
	}
	_, err := s.db.Exec(`UPDATE backup_plans SET last_run_at=?, last_status=?, last_detail=? WHERE id=?`, now, status, detail, id)
	return err
}
