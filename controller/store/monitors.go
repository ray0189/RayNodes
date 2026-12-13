package store

import "time"

type Monitor struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"` // http | keyword | tcp
	Target       string `json:"target"`
	IntervalSec  int    `json:"interval_sec"`
	TimeoutSec   int    `json:"timeout_sec"`
	ExpectStatus int    `json:"expect_status"` // 0 = any 2xx/3xx
	Keyword      string `json:"keyword"`
	Enabled      bool   `json:"enabled"`
}

type MonitorResult struct {
	TS       int64  `json:"ts"`
	Up       bool   `json:"up"`
	Ms       int64  `json:"ms"`
	Detail   string `json:"detail"`
	CertDays *int   `json:"cert_days,omitempty"`
}

func (s *Store) Monitors() ([]Monitor, error) {
	rows, err := s.db.Query(`SELECT id,name,kind,target,interval_sec,timeout_sec,expect_status,keyword,enabled FROM monitors ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Monitor{}
	for rows.Next() {
		var m Monitor
		if err := rows.Scan(&m.ID, &m.Name, &m.Kind, &m.Target, &m.IntervalSec, &m.TimeoutSec, &m.ExpectStatus, &m.Keyword, &m.Enabled); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) SaveMonitor(m *Monitor) error {
	if m.ID == 0 {
		r, err := s.db.Exec(`INSERT INTO monitors(name,kind,target,interval_sec,timeout_sec,expect_status,keyword,enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			m.Name, m.Kind, m.Target, m.IntervalSec, m.TimeoutSec, m.ExpectStatus, m.Keyword, m.Enabled, time.Now().Unix())
		if err != nil {
			return err
		}
		m.ID, _ = r.LastInsertId()
		return nil
	}
	_, err := s.db.Exec(`UPDATE monitors SET name=?,kind=?,target=?,interval_sec=?,timeout_sec=?,expect_status=?,keyword=?,enabled=? WHERE id=?`,
		m.Name, m.Kind, m.Target, m.IntervalSec, m.TimeoutSec, m.ExpectStatus, m.Keyword, m.Enabled, m.ID)
	return err
}

func (s *Store) DeleteMonitor(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM monitor_results WHERE monitor_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM monitors WHERE id=?`, id)
	return err
}

func (s *Store) AddMonitorResult(id int64, r MonitorResult) error {
	_, err := s.db.Exec(`INSERT INTO monitor_results(monitor_id,ts,up,ms,detail,cert_days) VALUES(?,?,?,?,?,?)`, id, r.TS, r.Up, r.Ms, r.Detail, r.CertDays)
	return err
}

func (s *Store) MonitorResults(id int64, since time.Time) ([]MonitorResult, error) {
	rows, err := s.db.Query(`SELECT ts,up,ms,detail,cert_days FROM monitor_results WHERE monitor_id=? AND ts>=? ORDER BY ts`, id, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonitorResult{}
	for rows.Next() {
		var r MonitorResult
		if err := rows.Scan(&r.TS, &r.Up, &r.Ms, &r.Detail, &r.CertDays); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PurgeMonitorResults(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM monitor_results WHERE ts<?`, before.Unix())
	return err
}
