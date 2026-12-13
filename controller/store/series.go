package store

// Tiered series storage. Buckets are keyed by (node, tier, bucket start).

type SeriesRow struct {
	TS   int64
	Data []byte
}

// PutSeries inserts a bucket if absent (raw tier: first sample in a 5 s
// bucket wins). Returns whether a row was written.
func (s *Store) PutSeries(node string, tier int, ts int64, data []byte) (bool, error) {
	r, err := s.db.Exec(`INSERT OR IGNORE INTO series(node_id,tier,ts,data) VALUES(?,?,?,?)`, node, tier, ts, data)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

// ReplaceSeries writes a rollup bucket (recomputed rollups replace old ones).
func (s *Store) ReplaceSeries(node string, tier int, ts int64, data []byte) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO series(node_id,tier,ts,data) VALUES(?,?,?,?)`, node, tier, ts, data)
	return err
}

func (s *Store) SeriesRange(node string, tier int, from, to int64, limit int) ([]SeriesRow, error) {
	rows, err := s.db.Query(`SELECT ts,data FROM series WHERE node_id=? AND tier=? AND ts>=? AND ts<? ORDER BY ts LIMIT ?`, node, tier, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SeriesRow
	for rows.Next() {
		var r SeriesRow
		if err := rows.Scan(&r.TS, &r.Data); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SeriesLatest(node string, tier int) (int64, []byte, error) {
	var ts int64
	var d []byte
	err := s.db.QueryRow(`SELECT ts,data FROM series WHERE node_id=? AND tier=? ORDER BY ts DESC LIMIT 1`, node, tier).Scan(&ts, &d)
	return ts, d, err
}

func (s *Store) SeriesFirst(node string, tier int) (int64, error) {
	var ts int64
	err := s.db.QueryRow(`SELECT ts FROM series WHERE node_id=? AND tier=? ORDER BY ts LIMIT 1`, node, tier).Scan(&ts)
	return ts, err
}

func (s *Store) MarkSeriesDirty(node string, tier int, ts int64) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO series_dirty(node_id,tier,ts) VALUES(?,?,?)`, node, tier, ts)
	return err
}

func (s *Store) TakeSeriesDirty(node string, tier int, limit int) ([]int64, error) {
	rows, err := s.db.Query(`SELECT ts FROM series_dirty WHERE node_id=? AND tier=? ORDER BY ts LIMIT ?`, node, tier, limit)
	if err != nil {
		return nil, err
	}
	var out []int64
	for rows.Next() {
		var t int64
		rows.Scan(&t)
		out = append(out, t)
	}
	rows.Close()
	for _, t := range out {
		s.db.Exec(`DELETE FROM series_dirty WHERE node_id=? AND tier=? AND ts=?`, node, tier, t)
	}
	return out, nil
}

func (s *Store) SeriesNodes() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT node_id FROM series`)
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

func (s *Store) PurgeSeries(tier int, before int64) error {
	_, err := s.db.Exec(`DELETE FROM series WHERE tier=? AND ts<?`, tier, before)
	return err
}

func (s *Store) SeriesBytes(node string) (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COALESCE(SUM(LENGTH(data)),0) FROM series WHERE node_id=?`, node).Scan(&n)
	return n, err
}

// TrimSeriesOldest deletes the oldest n rows of a tier for a node.
func (s *Store) TrimSeriesOldest(node string, tier int, n int) error {
	_, err := s.db.Exec(`DELETE FROM series WHERE node_id=? AND tier=? AND ts IN (SELECT ts FROM series WHERE node_id=? AND tier=? ORDER BY ts LIMIT ?)`, node, tier, node, tier, n)
	return err
}

func (s *Store) DeleteNodeSeries(node string) error {
	_, err := s.db.Exec(`DELETE FROM series WHERE node_id=?`, node)
	return err
}
