package store

import (
	"encoding/json"
	"time"
)

type UpdateSchedule struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Nodes        []string `json:"nodes"` // rollout order
	Schedule     string   `json:"schedule"`
	SecurityOnly bool     `json:"security_only"`
	Reboot       string   `json:"reboot"` // never | if-required
	Enabled      bool     `json:"enabled"`
	CreatedBy    string   `json:"created_by"`
	UpdatedAt    int64    `json:"updated_at"`
}

type UpdateRun struct {
	ID            int64  `json:"id"`
	NodeID        string `json:"node_id"`
	At            int64  `json:"at"`
	OK            bool   `json:"ok"`
	Upgraded      int    `json:"upgraded"`
	Rebooted      bool   `json:"rebooted"`
	RebootPending bool   `json:"reboot_pending"`
	Detail        string `json:"detail"`
	ScheduleID    int64  `json:"schedule_id"`
}

func (s *Store) SaveUpdateSchedule(u *UpdateSchedule) error {
	nodes, _ := json.Marshal(u.Nodes)
	now := time.Now().Unix()
	if u.ID == 0 {
		r, err := s.db.Exec(`INSERT INTO update_schedules(name,nodes,schedule,security_only,reboot,enabled,created_by,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
			u.Name, string(nodes), u.Schedule, u.SecurityOnly, u.Reboot, u.Enabled, u.CreatedBy, now)
		if err != nil {
			return err
		}
		u.ID, _ = r.LastInsertId()
		return nil
	}
	_, err := s.db.Exec(`UPDATE update_schedules SET name=?, nodes=?, schedule=?, security_only=?, reboot=?, enabled=?, updated_at=? WHERE id=?`,
		u.Name, string(nodes), u.Schedule, u.SecurityOnly, u.Reboot, u.Enabled, now, u.ID)
	return err
}

func (s *Store) DeleteUpdateSchedule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM update_schedules WHERE id=?`, id)
	return err
}

func (s *Store) UpdateSchedules() ([]UpdateSchedule, error) {
	rows, err := s.db.Query(`SELECT id,name,nodes,schedule,security_only,reboot,enabled,created_by,updated_at FROM update_schedules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpdateSchedule{}
	for rows.Next() {
		var u UpdateSchedule
		var nodes string
		if err := rows.Scan(&u.ID, &u.Name, &nodes, &u.Schedule, &u.SecurityOnly, &u.Reboot, &u.Enabled, &u.CreatedBy, &u.UpdatedAt); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(nodes), &u.Nodes)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateSchedule(id int64) *UpdateSchedule {
	us, _ := s.UpdateSchedules()
	for _, u := range us {
		if u.ID == id {
			return &u
		}
	}
	return nil
}

func (s *Store) AddUpdateRun(r UpdateRun) error {
	_, err := s.db.Exec(`INSERT INTO update_history(node_id,at,ok,upgraded,rebooted,reboot_pending,detail,schedule_id) VALUES(?,?,?,?,?,?,?,?)`,
		r.NodeID, r.At, r.OK, r.Upgraded, r.Rebooted, r.RebootPending, r.Detail, r.ScheduleID)
	s.db.Exec(`DELETE FROM update_history WHERE at < ?`, time.Now().AddDate(-1, 0, 0).Unix())
	return err
}

func (s *Store) UpdateRuns(limit int) ([]UpdateRun, error) {
	rows, err := s.db.Query(`SELECT id,node_id,at,ok,upgraded,rebooted,reboot_pending,detail,COALESCE(schedule_id,0) FROM update_history ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpdateRun{}
	for rows.Next() {
		var r UpdateRun
		if err := rows.Scan(&r.ID, &r.NodeID, &r.At, &r.OK, &r.Upgraded, &r.Rebooted, &r.RebootPending, &r.Detail, &r.ScheduleID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
