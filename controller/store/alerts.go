package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

// ---- alert rules

type AlertRule struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"` // offline cpu mem disk swap temp anomaly forecast
	Threshold   float64 `json:"threshold"`
	DurationSec int     `json:"duration_sec"`
	NodeID      string  `json:"node_id"`
	Enabled     bool    `json:"enabled"`
	Metric      string  `json:"metric"`       // anomaly and forecast rules
	EscalateSec int     `json:"escalate_sec"` // 0 = never escalate
}

func (s *Store) AlertRules() ([]AlertRule, error) {
	rows, err := s.db.Query(`SELECT id,name,kind,threshold,duration_sec,node_id,enabled,metric,escalate_sec FROM alert_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRule
	for rows.Next() {
		var r AlertRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Kind, &r.Threshold, &r.DurationSec, &r.NodeID, &r.Enabled, &r.Metric, &r.EscalateSec); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SaveAlertRule(r *AlertRule) error {
	if r.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO alert_rules(name,kind,threshold,duration_sec,node_id,enabled,metric,escalate_sec) VALUES(?,?,?,?,?,?,?,?)`,
			r.Name, r.Kind, r.Threshold, r.DurationSec, r.NodeID, r.Enabled, r.Metric, r.EscalateSec)
		if err == nil {
			r.ID, _ = res.LastInsertId()
		}
		return err
	}
	_, err := s.db.Exec(`UPDATE alert_rules SET name=?,kind=?,threshold=?,duration_sec=?,node_id=?,enabled=?,metric=?,escalate_sec=? WHERE id=?`,
		r.Name, r.Kind, r.Threshold, r.DurationSec, r.NodeID, r.Enabled, r.Metric, r.EscalateSec, r.ID)
	return err
}

func (s *Store) DeleteAlertRule(id int64) error {
	if _, err := s.db.Exec(`UPDATE alerts SET resolved_at=? WHERE rule_id=? AND resolved_at IS NULL`, time.Now().Unix(), id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM alert_rules WHERE id=?`, id)
	return err
}

// ---- alerts

type Alert struct {
	ID          int64  `json:"id"`
	RuleID      int64  `json:"rule_id"`
	NodeID      string `json:"node_id"`
	OpenedAt    int64  `json:"opened_at"`
	ResolvedAt  *int64 `json:"resolved_at"`
	Message     string `json:"message"`
	Severity    string `json:"severity"`
	Suppressed  string `json:"suppressed"` // why no notification was sent, if any
	AckedBy     string `json:"acked_by"`
	AckedAt     *int64 `json:"acked_at"`
	EscalatedAt *int64 `json:"escalated_at"`
}

const alertCols = `id,rule_id,node_id,opened_at,resolved_at,message,severity,suppressed,acked_by,acked_at,escalated_at`

func scanAlert(r scanner) (Alert, error) {
	var a Alert
	var res, ack, esc sql.NullInt64
	err := r.Scan(&a.ID, &a.RuleID, &a.NodeID, &a.OpenedAt, &res, &a.Message, &a.Severity, &a.Suppressed, &a.AckedBy, &ack, &esc)
	opt := func(n sql.NullInt64) *int64 {
		if !n.Valid {
			return nil
		}
		v := n.Int64
		return &v
	}
	a.ResolvedAt, a.AckedAt, a.EscalatedAt = opt(res), opt(ack), opt(esc)
	return a, err
}

func (s *Store) Alerts(openOnly bool, limit int) ([]Alert, error) {
	q := `SELECT ` + alertCols + ` FROM alerts`
	if openOnly {
		q += ` WHERE resolved_at IS NULL`
	}
	rows, err := s.db.Query(q+` ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetAlert(id int64) (*Alert, error) {
	a, err := scanAlert(s.db.QueryRow(`SELECT `+alertCols+` FROM alerts WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) OpenAlert(ruleID int64, node, msg, severity, suppressed string, at time.Time) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO alerts(rule_id,node_id,opened_at,message,severity,suppressed) VALUES(?,?,?,?,?,?)`,
		ruleID, node, at.Unix(), msg, severity, suppressed)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ResolveAlert(id int64, at time.Time) error {
	_, err := s.db.Exec(`UPDATE alerts SET resolved_at=? WHERE id=?`, at.Unix(), id)
	return err
}

// AckAlert records an acknowledgement once; it reports whether it changed anything.
func (s *Store) AckAlert(id int64, user string, at time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE alerts SET acked_by=?, acked_at=? WHERE id=? AND acked_at IS NULL AND resolved_at IS NULL`, user, at.Unix(), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// MarkEscalated sets the escalation time once; it reports whether this call did.
func (s *Store) MarkEscalated(id int64, at time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE alerts SET escalated_at=?, severity='critical' WHERE id=? AND escalated_at IS NULL AND acked_at IS NULL AND resolved_at IS NULL`, at.Unix(), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ---- maintenance windows

// Maintenance silences notifications for a scope: "*" (everything),
// "node:<id>" or "monitor:<id>". Alerts are still recorded.
type Maintenance struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	StartsAt  int64  `json:"starts_at"`
	EndsAt    int64  `json:"ends_at"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

// Maintenances returns windows that end after since, soonest first.
func (s *Store) Maintenances(since time.Time) ([]Maintenance, error) {
	rows, err := s.db.Query(`SELECT id,name,scope,starts_at,ends_at,created_by,created_at FROM maintenance WHERE ends_at>? ORDER BY starts_at LIMIT 500`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Maintenance
	for rows.Next() {
		var m Maintenance
		if err := rows.Scan(&m.ID, &m.Name, &m.Scope, &m.StartsAt, &m.EndsAt, &m.CreatedBy, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) CountMaintenances(since time.Time) (n int, err error) {
	err = s.db.QueryRow(`SELECT COUNT(*) FROM maintenance WHERE ends_at>?`, since.Unix()).Scan(&n)
	return
}

func (s *Store) AddMaintenance(m *Maintenance) error {
	res, err := s.db.Exec(`INSERT INTO maintenance(name,scope,starts_at,ends_at,created_by,created_at) VALUES(?,?,?,?,?,?)`,
		m.Name, m.Scope, m.StartsAt, m.EndsAt, m.CreatedBy, m.CreatedAt)
	if err == nil {
		m.ID, _ = res.LastInsertId()
	}
	return err
}

// EndMaintenance ends an active window now, or removes one not yet started.
func (s *Store) EndMaintenance(id int64, at time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM maintenance WHERE id=? AND starts_at>?`, id, at.Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE maintenance SET ends_at=? WHERE id=? AND ends_at>?`, at.Unix(), id, at.Unix())
	return err
}

func (s *Store) PurgeMaintenance(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM maintenance WHERE ends_at<?`, before.Unix())
	return err
}

// ---- incidents

type Incident struct {
	ID         int64           `json:"id"`
	OpenedAt   int64           `json:"opened_at"`
	UpdatedAt  int64           `json:"updated_at"`
	ResolvedAt *int64          `json:"resolved_at"`
	Title      string          `json:"title"`
	Data       json.RawMessage `json:"data"`
}

func (s *Store) SaveIncident(in *Incident) error {
	if in.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO incidents(opened_at,updated_at,resolved_at,title,data) VALUES(?,?,?,?,?)`,
			in.OpenedAt, in.UpdatedAt, in.ResolvedAt, in.Title, string(in.Data))
		if err == nil {
			in.ID, _ = res.LastInsertId()
		}
		return err
	}
	_, err := s.db.Exec(`UPDATE incidents SET updated_at=?,resolved_at=?,title=?,data=? WHERE id=?`,
		in.UpdatedAt, in.ResolvedAt, in.Title, string(in.Data), in.ID)
	return err
}

func (s *Store) Incidents(openOnly bool, limit int) ([]Incident, error) {
	q := `SELECT id,opened_at,updated_at,resolved_at,title,data FROM incidents`
	if openOnly {
		q += ` WHERE resolved_at IS NULL`
	}
	rows, err := s.db.Query(q+` ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		var in Incident
		var res sql.NullInt64
		var data string
		if err := rows.Scan(&in.ID, &in.OpenedAt, &in.UpdatedAt, &res, &in.Title, &data); err != nil {
			return nil, err
		}
		if res.Valid {
			v := res.Int64
			in.ResolvedAt = &v
		}
		in.Data = json.RawMessage(data)
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *Store) PurgeIncidents(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM incidents WHERE resolved_at IS NOT NULL AND resolved_at<?`, before.Unix())
	return err
}

func (s *Store) SetAlertSuppressed(id int64, reason string) error {
	_, err := s.db.Exec(`UPDATE alerts SET suppressed=? WHERE id=?`, reason, id)
	return err
}
