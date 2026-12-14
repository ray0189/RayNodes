package store

import (
	"strings"
	"time"
)

type FileState struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   string `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	MTime  int64  `json:"mtime"`
}

func (s *Store) FIMState(node string) (map[string]FileState, error) {
	rows, err := s.db.Query(`SELECT path,sha256,size,mode,uid,gid,mtime FROM fim_state WHERE node_id=?`, node)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]FileState{}
	for rows.Next() {
		var f FileState
		if err := rows.Scan(&f.Path, &f.SHA256, &f.Size, &f.Mode, &f.UID, &f.GID, &f.MTime); err != nil {
			return nil, err
		}
		out[f.Path] = f
	}
	return out, rows.Err()
}

// ReplaceFIMState stores a node's current file states (the new baseline).
func (s *Store) ReplaceFIMState(node string, fs []FileState) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM fim_state WHERE node_id=?`, node); err != nil {
		return err
	}
	for _, f := range fs {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO fim_state(node_id,path,sha256,size,mode,uid,gid,mtime) VALUES(?,?,?,?,?,?,?,?)`,
			node, f.Path, f.SHA256, f.Size, f.Mode, f.UID, f.GID, f.MTime); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type SecurityEvent struct {
	ID      int64  `json:"id"`
	NodeID  string `json:"node_id"`
	TS      int64  `json:"ts"`
	Kind    string `json:"kind"` // fim.added fim.changed fim.removed fim.baseline ssh.accepted ssh.failed ssh.invalid_user
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
}

func (s *Store) AddSecurityEvents(evs []SecurityEvent) error {
	if len(evs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, e := range evs {
		if _, err := tx.Exec(`INSERT INTO security_events(node_id,ts,kind,subject,detail) VALUES(?,?,?,?,?)`, e.NodeID, e.TS, e.Kind, e.Subject, e.Detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SecurityEvents lists newest first; nodes nil means all; kindPrefix filters.
func (s *Store) SecurityEvents(nodes []string, kindPrefix string, limit int) ([]SecurityEvent, error) {
	q := `SELECT id,node_id,ts,kind,subject,detail FROM security_events WHERE kind LIKE ? ESCAPE '\'`
	args := []any{likeEscape(kindPrefix) + "%"}
	if nodes != nil {
		if len(nodes) == 0 {
			return []SecurityEvent{}, nil
		}
		q += ` AND node_id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(nodes)), ",") + `)`
		for _, n := range nodes {
			args = append(args, n)
		}
	}
	rows, err := s.db.Query(q+` ORDER BY ts DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityEvent{}
	for rows.Next() {
		var e SecurityEvent
		if err := rows.Scan(&e.ID, &e.NodeID, &e.TS, &e.Kind, &e.Subject, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) CountSecurityEvents(node, kindPrefix string, since int64) (n int, err error) {
	err = s.db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE node_id=? AND kind LIKE ? ESCAPE '\' AND ts>=?`, node, likeEscape(kindPrefix)+"%", since).Scan(&n)
	return
}

func (s *Store) PurgeSecurityEvents(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM security_events WHERE ts<?`, before.Unix())
	return err
}

// NoteSSHSource records a successful login source; it reports whether the
// (user, address) pair is new for this node.
func (s *Store) NoteSSHSource(node, user, ip string, ts int64) (bool, error) {
	res, err := s.db.Exec(`INSERT OR IGNORE INTO ssh_sources(node_id,user,ip,first_seen,last_seen,count) VALUES(?,?,?,?,?,1)`, node, user, ip, ts, ts)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return true, nil
	}
	_, err = s.db.Exec(`UPDATE ssh_sources SET last_seen=MAX(last_seen,?), count=count+1 WHERE node_id=? AND user=? AND ip=?`, ts, node, user, ip)
	return false, err
}

func (s *Store) CountSSHSources(node string) (n int, err error) {
	err = s.db.QueryRow(`SELECT COUNT(*) FROM ssh_sources WHERE node_id=?`, node).Scan(&n)
	return
}

// ---- dashboards

type Dashboard struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	Shared    bool   `json:"shared"`
	Spec      string `json:"spec"` // JSON, validated by the server
	UpdatedAt int64  `json:"updated_at"`
}

func (s *Store) Dashboards() ([]Dashboard, error) {
	rows, err := s.db.Query(`SELECT id,name,owner,shared,spec,updated_at FROM dashboards ORDER BY name LIMIT 2000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Dashboard{}
	for rows.Next() {
		var d Dashboard
		if err := rows.Scan(&d.ID, &d.Name, &d.Owner, &d.Shared, &d.Spec, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) SaveDashboard(d *Dashboard) error {
	if d.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO dashboards(name,owner,shared,spec,updated_at) VALUES(?,?,?,?,?)`, d.Name, d.Owner, d.Shared, d.Spec, d.UpdatedAt)
		if err == nil {
			d.ID, _ = res.LastInsertId()
		}
		return err
	}
	_, err := s.db.Exec(`UPDATE dashboards SET name=?,shared=?,spec=?,updated_at=? WHERE id=?`, d.Name, d.Shared, d.Spec, d.UpdatedAt, d.ID)
	return err
}

func (s *Store) DeleteDashboard(id int64) error {
	_, err := s.db.Exec(`DELETE FROM dashboards WHERE id=?`, id)
	return err
}
