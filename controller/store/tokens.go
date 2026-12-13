package store

import (
	"database/sql"
	"errors"
	"time"
)

type EnrolToken struct {
	ID        string     `json:"id"`
	Mode      string     `json:"mode"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at"`
	NodeID    string     `json:"node_id"`
}

func (s *Store) CreateEnrolToken(id string, hash []byte, mode, by string, now, exp time.Time) error {
	_, err := s.db.Exec(`INSERT INTO enrol_tokens(id,hash,mode,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?)`,
		id, hash, mode, by, now.Unix(), exp.Unix())
	return err
}

// ConsumeEnrolToken atomically marks an unused, unexpired token as used and
// returns it. A token can be consumed exactly once.
func (s *Store) ConsumeEnrolToken(hash []byte, ip string, now time.Time) (*EnrolToken, error) {
	t := &EnrolToken{}
	var created, exp int64
	err := s.db.QueryRow(`UPDATE enrol_tokens SET used_at=?, used_ip=? WHERE hash=? AND used_at IS NULL AND expires_at>?
		RETURNING id,mode,created_by,created_at,expires_at`, now.Unix(), ip, hash, now.Unix()).
		Scan(&t.ID, &t.Mode, &t.CreatedBy, &created, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt, t.ExpiresAt = time.Unix(created, 0), time.Unix(exp, 0)
	u := now
	t.UsedAt = &u
	return t, nil
}

func (s *Store) SetEnrolTokenNode(id, nodeID string) error {
	_, err := s.db.Exec(`UPDATE enrol_tokens SET node_id=? WHERE id=?`, nodeID, id)
	return err
}

func (s *Store) GetEnrolToken(id string) (*EnrolToken, error) {
	t := &EnrolToken{}
	var created, exp int64
	var used sql.NullInt64
	err := s.db.QueryRow(`SELECT id,mode,created_by,created_at,expires_at,used_at,node_id FROM enrol_tokens WHERE id=?`, id).
		Scan(&t.ID, &t.Mode, &t.CreatedBy, &created, &exp, &used, &t.NodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt, t.ExpiresAt = time.Unix(created, 0), time.Unix(exp, 0)
	if used.Valid {
		u := time.Unix(used.Int64, 0)
		t.UsedAt = &u
	}
	return t, nil
}

// PurgeEnrolTokens deletes tokens that expired more than a day ago.
func (s *Store) PurgeEnrolTokens(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM enrol_tokens WHERE expires_at<?`, now.Add(-24*time.Hour).Unix())
	return err
}
