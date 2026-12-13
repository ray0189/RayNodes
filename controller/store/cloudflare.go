package store

import "time"

type CFManaged struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"` // "ingress" | "dns" | "tunnel"
	AccountID string    `json:"account_id"`
	TunnelID  string    `json:"tunnel_id"`
	ZoneID    string    `json:"zone_id"`
	RecordID  string    `json:"record_id"`
	Hostname  string    `json:"hostname"`
	Service   string    `json:"service"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Store) AddCFManaged(m *CFManaged) error {
	_, err := s.db.Exec(`INSERT INTO cf_managed(kind,account_id,tunnel_id,zone_id,record_id,hostname,service,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		m.Kind, m.AccountID, m.TunnelID, m.ZoneID, m.RecordID, m.Hostname, m.Service, time.Now().Unix())
	return err
}

func (s *Store) CFManagedList() ([]CFManaged, error) {
	rows, err := s.db.Query(`SELECT id,kind,account_id,tunnel_id,zone_id,record_id,hostname,service,created_at FROM cf_managed ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CFManaged
	for rows.Next() {
		var m CFManaged
		var ts int64
		if err := rows.Scan(&m.ID, &m.Kind, &m.AccountID, &m.TunnelID, &m.ZoneID, &m.RecordID, &m.Hostname, &m.Service, &ts); err != nil {
			return nil, err
		}
		m.CreatedAt = time.Unix(ts, 0)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeleteCFManaged(id int64) error {
	_, err := s.db.Exec(`DELETE FROM cf_managed WHERE id=?`, id)
	return err
}
