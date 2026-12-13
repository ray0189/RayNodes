package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// DB exposes the handle for maintenance (backup).
func (s *Store) DB() *sql.DB { return s.db }

// ---- users (extended)

type UserInfo struct {
	ID        int64   `json:"id"`
	Username  string  `json:"username"`
	Role      string  `json:"role"`
	Disabled  bool    `json:"disabled"`
	TOTP      bool    `json:"totp"`
	Passkeys  int     `json:"passkeys"`
	CreatedAt int64   `json:"created_at"`
	Grants    []Grant `json:"grants"`
}

type Grant struct {
	NodeID string   `json:"node_id"`
	Caps   []string `json:"caps"`
}

func (s *Store) ListUsers() ([]UserInfo, error) {
	rows, err := s.db.Query(`SELECT u.id,u.username,u.role,u.disabled,u.totp_secret!='',u.created_at,(SELECT count(*) FROM passkeys p WHERE p.user_id=u.id) FROM users u ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	var out []UserInfo
	for rows.Next() {
		var u UserInfo
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Disabled, &u.TOTP, &u.CreatedAt, &u.Passkeys); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, u)
	}
	rows.Close()
	for i := range out {
		out[i].Grants, _ = s.Grants(out[i].ID)
	}
	return out, nil
}

func (s *Store) UpdateUser(id int64, role *string, disabled *bool, hash *string) error {
	if role != nil {
		if _, err := s.db.Exec(`UPDATE users SET role=? WHERE id=?`, *role, id); err != nil {
			return err
		}
	}
	if disabled != nil {
		if _, err := s.db.Exec(`UPDATE users SET disabled=? WHERE id=?`, *disabled, id); err != nil {
			return err
		}
	}
	if hash != nil {
		if _, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, *hash, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) DeleteUser(id int64) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	return err
}

func (s *Store) CountAdmins() (n int, err error) {
	err = s.db.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n)
	return
}

func (s *Store) DeleteUserSessions(id int64, except []byte) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=? AND token_hash!=?`, id, except)
	return err
}

type SessionInfo struct {
	Current   bool   `json:"current"`
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	LastSeen  int64  `json:"last_seen"`
	IP        string `json:"ip"`
}

func (s *Store) UserSessions(uid int64, current []byte) ([]SessionInfo, error) {
	rows, err := s.db.Query(`SELECT token_hash,created_at,last_seen,ip FROM sessions WHERE user_id=? ORDER BY last_seen DESC`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionInfo
	for rows.Next() {
		var h []byte
		var si SessionInfo
		var ip sql.NullString
		if err := rows.Scan(&h, &si.CreatedAt, &si.LastSeen, &ip); err != nil {
			return nil, err
		}
		si.IP, si.Current = ip.String, string(h) == string(current)
		si.ID = strings.ToUpper(hexs(h[:6]))
		out = append(out, si)
	}
	return out, rows.Err()
}

func hexs(b []byte) string {
	const d = "0123456789abcdef"
	o := make([]byte, len(b)*2)
	for i, c := range b {
		o[i*2], o[i*2+1] = d[c>>4], d[c&15]
	}
	return string(o)
}

// ---- TOTP & recovery

func (s *Store) TOTP(uid int64) (secret string, lastStep int64, err error) {
	err = s.db.QueryRow(`SELECT totp_secret,totp_last_step FROM users WHERE id=?`, uid).Scan(&secret, &lastStep)
	return
}

func (s *Store) SetTOTP(uid int64, secret string) error {
	_, err := s.db.Exec(`UPDATE users SET totp_secret=?, totp_last_step=0 WHERE id=?`, secret, uid)
	return err
}

// UseTOTPStep records step atomically; returns false if already used (replay).
func (s *Store) UseTOTPStep(uid, step int64) (bool, error) {
	res, err := s.db.Exec(`UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?`, step, uid, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) SetRecoveryCodes(uid int64, hashes [][]byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id=?`, uid); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(`INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)`, uid, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UseRecoveryCode(uid int64, h []byte) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM recovery_codes WHERE user_id=? AND code_hash=?`, uid, h)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) RecoveryCount(uid int64) (n int, err error) {
	err = s.db.QueryRow(`SELECT count(*) FROM recovery_codes WHERE user_id=?`, uid).Scan(&n)
	return
}

// ---- passkeys

func (s *Store) WebAuthnHandle(uid int64, gen func() []byte) ([]byte, error) {
	var h []byte
	if err := s.db.QueryRow(`SELECT webauthn_handle FROM users WHERE id=?`, uid).Scan(&h); err != nil {
		return nil, err
	}
	if len(h) > 0 {
		return h, nil
	}
	h = gen()
	_, err := s.db.Exec(`UPDATE users SET webauthn_handle=? WHERE id=?`, h, uid)
	return h, err
}

func (s *Store) UserByHandle(h []byte) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT id,username,password_hash,role,disabled FROM users WHERE webauthn_handle=?`, h))
}

type Passkey struct {
	ID        []byte `json:"id"`
	Name      string `json:"name"`
	Data      string `json:"-"`
	CreatedAt int64  `json:"created_at"`
	LastUsed  *int64 `json:"last_used"`
}

func (s *Store) Passkeys(uid int64) ([]Passkey, error) {
	rows, err := s.db.Query(`SELECT id,name,data,created_at,last_used FROM passkeys WHERE user_id=? ORDER BY created_at`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var lu sql.NullInt64
		if err := rows.Scan(&p.ID, &p.Name, &p.Data, &p.CreatedAt, &lu); err != nil {
			return nil, err
		}
		if lu.Valid {
			p.LastUsed = &lu.Int64
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) AddPasskey(uid int64, id []byte, name, data string) error {
	_, err := s.db.Exec(`INSERT INTO passkeys(id,user_id,name,data,created_at) VALUES(?,?,?,?,?)`, id, uid, name, data, time.Now().Unix())
	return err
}

func (s *Store) UpdatePasskey(id []byte, data string) error {
	_, err := s.db.Exec(`UPDATE passkeys SET data=?, last_used=? WHERE id=?`, data, time.Now().Unix(), id)
	return err
}

func (s *Store) DeletePasskey(uid int64, id []byte) error {
	res, err := s.db.Exec(`DELETE FROM passkeys WHERE user_id=? AND id=?`, uid, id)
	if err == nil {
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
	}
	return err
}

// ---- grants

func (s *Store) Grants(uid int64) ([]Grant, error) {
	rows, err := s.db.Query(`SELECT node_id,caps FROM grants WHERE user_id=? ORDER BY node_id`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Grant{}
	for rows.Next() {
		var g Grant
		var caps string
		if err := rows.Scan(&g.NodeID, &caps); err != nil {
			return nil, err
		}
		if caps != "" {
			g.Caps = strings.Split(caps, ",")
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) SetGrants(uid int64, gs []Grant) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM grants WHERE user_id=?`, uid); err != nil {
		return err
	}
	for _, g := range gs {
		if _, err := tx.Exec(`INSERT INTO grants(user_id,node_id,caps) VALUES(?,?,?)`, uid, g.NodeID, strings.Join(g.Caps, ",")); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- forwards

type Forward struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	SrcNode    string `json:"src_node"`
	ListenPort int    `json:"listen_port"`
	DstNode    string `json:"dst_node"`
	Target     string `json:"target"`
	Enabled    bool   `json:"enabled"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
}

const fwdCols = `id,name,src_node,listen_port,dst_node,target,enabled,created_by,created_at`

func scanFwd(r scanner) (*Forward, error) {
	f := &Forward{}
	err := r.Scan(&f.ID, &f.Name, &f.SrcNode, &f.ListenPort, &f.DstNode, &f.Target, &f.Enabled, &f.CreatedBy, &f.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return f, err
}

func (s *Store) Forwards(where string, args ...any) ([]*Forward, error) {
	rows, err := s.db.Query(`SELECT `+fwdCols+` FROM forwards `+where+` ORDER BY name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Forward
	for rows.Next() {
		f, err := scanFwd(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) GetForward(id string) (*Forward, error) {
	return scanFwd(s.db.QueryRow(`SELECT `+fwdCols+` FROM forwards WHERE id=?`, id))
}

func (s *Store) CreateForward(f *Forward) error {
	_, err := s.db.Exec(`INSERT INTO forwards(`+fwdCols+`) VALUES(?,?,?,?,?,?,?,?,?)`, f.ID, f.Name, f.SrcNode, f.ListenPort, f.DstNode, f.Target, f.Enabled, f.CreatedBy, f.CreatedAt)
	return err
}

func (s *Store) SetForwardEnabled(id string, on bool) error {
	_, err := s.db.Exec(`UPDATE forwards SET enabled=? WHERE id=?`, on, id)
	return err
}

func (s *Store) DeleteForward(id string) error {
	_, err := s.db.Exec(`DELETE FROM forwards WHERE id=?`, id)
	return err
}

// ---- alerts

type AlertRule struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Threshold   float64 `json:"threshold"`
	DurationSec int     `json:"duration_sec"`
	NodeID      string  `json:"node_id"`
	Enabled     bool    `json:"enabled"`
}

func (s *Store) AlertRules() ([]AlertRule, error) {
	rows, err := s.db.Query(`SELECT id,name,kind,threshold,duration_sec,node_id,enabled FROM alert_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRule
	for rows.Next() {
		var r AlertRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Kind, &r.Threshold, &r.DurationSec, &r.NodeID, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SaveAlertRule(r *AlertRule) error {
	if r.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO alert_rules(name,kind,threshold,duration_sec,node_id,enabled) VALUES(?,?,?,?,?,?)`, r.Name, r.Kind, r.Threshold, r.DurationSec, r.NodeID, r.Enabled)
		if err == nil {
			r.ID, _ = res.LastInsertId()
		}
		return err
	}
	_, err := s.db.Exec(`UPDATE alert_rules SET name=?,kind=?,threshold=?,duration_sec=?,node_id=?,enabled=? WHERE id=?`, r.Name, r.Kind, r.Threshold, r.DurationSec, r.NodeID, r.Enabled, r.ID)
	return err
}

func (s *Store) DeleteAlertRule(id int64) error {
	if _, err := s.db.Exec(`UPDATE alerts SET resolved_at=? WHERE rule_id=? AND resolved_at IS NULL`, time.Now().Unix(), id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM alert_rules WHERE id=?`, id)
	return err
}

type Alert struct {
	ID         int64  `json:"id"`
	RuleID     int64  `json:"rule_id"`
	NodeID     string `json:"node_id"`
	OpenedAt   int64  `json:"opened_at"`
	ResolvedAt *int64 `json:"resolved_at"`
	Message    string `json:"message"`
}

func (s *Store) Alerts(openOnly bool, limit int) ([]Alert, error) {
	q := `SELECT id,rule_id,node_id,opened_at,resolved_at,message FROM alerts`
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
		var a Alert
		var r sql.NullInt64
		if err := rows.Scan(&a.ID, &a.RuleID, &a.NodeID, &a.OpenedAt, &r, &a.Message); err != nil {
			return nil, err
		}
		if r.Valid {
			a.ResolvedAt = &r.Int64
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) OpenAlert(ruleID int64, node, msg string, at time.Time) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO alerts(rule_id,node_id,opened_at,message) VALUES(?,?,?,?)`, ruleID, node, at.Unix(), msg)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ResolveAlert(id int64, at time.Time) error {
	_, err := s.db.Exec(`UPDATE alerts SET resolved_at=? WHERE id=?`, at.Unix(), id)
	return err
}

// ---- tasks

type Task struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Schedule   string   `json:"schedule"`
	Command    string   `json:"command"`
	Nodes      []string `json:"nodes"`
	TimeoutSec int      `json:"timeout_sec"`
	Enabled    bool     `json:"enabled"`
	CreatedBy  string   `json:"created_by"`
	CreatedAt  int64    `json:"created_at"`
	LastRun    *int64   `json:"last_run"`
}

func (s *Store) Tasks() ([]Task, error) {
	rows, err := s.db.Query(`SELECT id,name,schedule,command,nodes,timeout_sec,enabled,created_by,created_at,last_run FROM tasks ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		var t Task
		var nodes string
		var lr sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Name, &t.Schedule, &t.Command, &nodes, &t.TimeoutSec, &t.Enabled, &t.CreatedBy, &t.CreatedAt, &lr); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(nodes), &t.Nodes)
		if lr.Valid {
			t.LastRun = &lr.Int64
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) SaveTask(t *Task) error {
	nodes, _ := json.Marshal(t.Nodes)
	if t.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO tasks(name,schedule,command,nodes,timeout_sec,enabled,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
			t.Name, t.Schedule, t.Command, string(nodes), t.TimeoutSec, t.Enabled, t.CreatedBy, time.Now().Unix())
		if err == nil {
			t.ID, _ = res.LastInsertId()
		}
		return err
	}
	_, err := s.db.Exec(`UPDATE tasks SET name=?,schedule=?,command=?,nodes=?,timeout_sec=?,enabled=? WHERE id=?`, t.Name, t.Schedule, t.Command, string(nodes), t.TimeoutSec, t.Enabled, t.ID)
	return err
}

func (s *Store) DeleteTask(id int64) error {
	_, err := s.db.Exec(`DELETE FROM tasks WHERE id=?`, id)
	if err == nil {
		_, err = s.db.Exec(`DELETE FROM task_runs WHERE task_id=?`, id)
	}
	return err
}

type TaskRun struct {
	ID         int64  `json:"id"`
	TaskID     int64  `json:"task_id"`
	NodeID     string `json:"node_id"`
	StartedAt  int64  `json:"started_at"`
	DurationMs int64  `json:"duration_ms"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output"`
	Error      string `json:"error"`
}

func (s *Store) AddTaskRun(r TaskRun) error {
	if _, err := s.db.Exec(`INSERT INTO task_runs(task_id,node_id,started_at,duration_ms,exit_code,output,error) VALUES(?,?,?,?,?,?,?)`,
		r.TaskID, r.NodeID, r.StartedAt, r.DurationMs, r.ExitCode, r.Output, r.Error); err != nil {
		return err
	}
	s.db.Exec(`UPDATE tasks SET last_run=? WHERE id=?`, r.StartedAt, r.TaskID)
	_, err := s.db.Exec(`DELETE FROM task_runs WHERE task_id=? AND id NOT IN (SELECT id FROM task_runs WHERE task_id=? ORDER BY id DESC LIMIT 200)`, r.TaskID, r.TaskID)
	return err
}

func (s *Store) TaskRuns(taskID int64, limit int) ([]TaskRun, error) {
	rows, err := s.db.Query(`SELECT id,task_id,node_id,started_at,duration_ms,exit_code,output,error FROM task_runs WHERE task_id=? ORDER BY id DESC LIMIT ?`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskRun
	for rows.Next() {
		var r TaskRun
		if err := rows.Scan(&r.ID, &r.TaskID, &r.NodeID, &r.StartedAt, &r.DurationMs, &r.ExitCode, &r.Output, &r.Error); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- settings

func (s *Store) Setting(k, def string) string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, k).Scan(&v); err != nil {
		return def
	}
	return v
}

func (s *Store) SetSetting(k, v string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v)
	return err
}
