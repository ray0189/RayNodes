package store

import (
	"strings"
	"time"
)

type LogRow struct {
	ID       int64  `json:"id"`
	NodeID   string `json:"node_id"`
	TS       int64  `json:"ts"` // unix ms
	Priority int    `json:"p"`
	Unit     string `json:"unit,omitempty"`
	Ident    string `json:"ident,omitempty"`
	Msg      string `json:"msg"`
}

// InsertLogs stores lines in one transaction.
func (s *Store) InsertLogs(rows []LogRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO logs(node_id,ts,prio,unit,ident,msg) VALUES(?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer st.Close()
	for _, r := range rows {
		if _, err := st.Exec(r.NodeID, r.TS, r.Priority, r.Unit, r.Ident, r.Msg); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

type LogQuery struct {
	Nodes    []string // required: the nodes the caller may read
	From, To int64    // unix ms; 0 = open
	MaxPrio  int      // include priorities 0..MaxPrio
	Unit     string   // exact unit or identifier
	Text     string   // substring (case-insensitive for ASCII)
	BeforeID int64    // paging: only rows with id < BeforeID
	Limit    int
}

// likeEscape escapes LIKE wildcards; used with ESCAPE '\'.
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (s *Store) SearchLogs(q LogQuery) ([]LogRow, error) {
	if len(q.Nodes) == 0 {
		return nil, nil
	}
	if q.Limit <= 0 || q.Limit > 1000 {
		q.Limit = 200
	}
	var where []string
	var args []any
	ph := strings.TrimSuffix(strings.Repeat("?,", len(q.Nodes)), ",")
	where = append(where, "node_id IN ("+ph+")")
	for _, n := range q.Nodes {
		args = append(args, n)
	}
	where = append(where, "prio <= ?")
	args = append(args, q.MaxPrio)
	if q.From > 0 {
		where = append(where, "ts >= ?")
		args = append(args, q.From)
	}
	if q.To > 0 {
		where = append(where, "ts < ?")
		args = append(args, q.To)
	}
	if q.Unit != "" {
		where = append(where, "(unit = ? OR ident = ?)")
		args = append(args, q.Unit, q.Unit)
	}
	if q.BeforeID > 0 {
		where = append(where, "id < ?")
		args = append(args, q.BeforeID)
	}
	if t := strings.TrimSpace(q.Text); t != "" {
		if len([]rune(t)) >= 3 {
			// FTS5 phrase: double any quotes; the trigram tokenizer matches substrings.
			where = append(where, `id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?)`)
			args = append(args, `"`+strings.ReplaceAll(t, `"`, `""`)+`"`)
		} else {
			where = append(where, `msg LIKE ? ESCAPE '\'`)
			args = append(args, "%"+likeEscape(t)+"%")
		}
	}
	args = append(args, q.Limit)
	rows, err := s.db.Query(`SELECT id,node_id,ts,prio,unit,ident,msg FROM logs WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogRow
	for rows.Next() {
		var r LogRow
		if err := rows.Scan(&r.ID, &r.NodeID, &r.TS, &r.Priority, &r.Unit, &r.Ident, &r.Msg); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LogUnits lists the distinct units/identifiers recently seen for nodes.
func (s *Store) LogUnits(nodes []string, since time.Time) ([]string, error) {
	if len(nodes) == 0 {
		return nil, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(nodes)), ",")
	args := []any{since.UnixMilli()}
	for _, n := range nodes {
		args = append(args, n)
	}
	rows, err := s.db.Query(`SELECT DISTINCT CASE WHEN unit != '' THEN unit ELSE ident END u FROM logs WHERE ts >= ? AND node_id IN (`+ph+`) AND u != '' ORDER BY u LIMIT 500`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		rows.Scan(&u)
		out = append(out, u)
	}
	return out, rows.Err()
}

// PurgeLogs deletes lines older than before (unix ms), in chunks so the
// single writer is never held for long.
func (s *Store) PurgeLogs(before int64) (int64, error) {
	var total int64
	for {
		r, err := s.db.Exec(`DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE ts < ? LIMIT 5000)`, before)
		if err != nil {
			return total, err
		}
		n, _ := r.RowsAffected()
		total += n
		if n < 5000 {
			return total, nil
		}
	}
}

// LogBytes approximates a node's log storage (text plus index overhead).
func (s *Store) LogBytes(node string) (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COALESCE(SUM(length(msg)+length(unit)+length(ident)+48),0)*4 FROM logs WHERE node_id=?`, node).Scan(&n)
	return n, err
}

// TrimLogsOldest deletes a node's n oldest lines.
func (s *Store) TrimLogsOldest(node string, n int) error {
	_, err := s.db.Exec(`DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE node_id=? ORDER BY ts LIMIT ?)`, node, n)
	return err
}

func (s *Store) LogNodes() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT node_id FROM logs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		out = append(out, n)
	}
	return out, rows.Err()
}
