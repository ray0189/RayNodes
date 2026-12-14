package store

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// MonitorConfig holds kind-specific settings (stored as JSON).
type MonitorConfig struct {
	JSONPath   string  `json:"json_path,omitempty"`
	JSONExpect string  `json:"json_expect,omitempty"`
	DNSType    string  `json:"dns_type,omitempty"`
	DNSServer  string  `json:"dns_server,omitempty"`
	DNSExpect  string  `json:"dns_expect,omitempty"`
	Count      int     `json:"count,omitempty"`
	MaxLossPct float64 `json:"max_loss_pct,omitempty"`
	DBKind     string  `json:"db_kind,omitempty"`
	// push (heartbeat) monitors: expected every IntervalSec, or on Cron
	GraceSec int    `json:"grace_sec,omitempty"`
	Cron     string `json:"cron,omitempty"`
	// DependsOn names a device this check relies on (for example the host
	// that serves it). While that device is offline the monitor's
	// notifications are held back and incidents link the two.
	DependsOn string `json:"depends_on,omitempty"`
	// metrics (app integration)
	Metrics    []string `json:"metrics,omitempty"`
	MetricRule string   `json:"metric_rule,omitempty"`
}

type Monitor struct {
	ID           int64         `json:"id"`
	Name         string        `json:"name"`
	Kind         string        `json:"kind"` // http keyword json tcp dns ping websocket db push
	Target       string        `json:"target"`
	IntervalSec  int           `json:"interval_sec"`
	TimeoutSec   int           `json:"timeout_sec"`
	ExpectStatus int           `json:"expect_status"` // 0 = any 2xx/3xx
	Keyword      string        `json:"keyword"`
	Enabled      bool          `json:"enabled"`
	Config       MonitorConfig `json:"config"`
	// Sources lists node ids the check also runs from; "" = controller.
	Sources    []string `json:"sources"`
	SLO        float64  `json:"slo"`         // target uptime percent over 30 days; 0 = none
	PublicName string   `json:"public_name"` // name shown on status pages
	PushHash   string   `json:"-"`
	// Secret holds sealed integration credentials (AES-256-GCM); never
	// returned by the API.
	Secret string `json:"-"`
}

type MonitorResult struct {
	TS       int64              `json:"ts"`
	Up       bool               `json:"up"`
	Ms       int64              `json:"ms"`
	Detail   string             `json:"detail"`
	CertDays *int               `json:"cert_days,omitempty"`
	Source   string             `json:"source,omitempty"`
	LossPct  *float64           `json:"loss,omitempty"`
	JitterMs *float64           `json:"jitter,omitempty"`
	Metrics  map[string]float64 `json:"metrics,omitempty"`
}

const monCols = `id,name,kind,target,interval_sec,timeout_sec,expect_status,keyword,enabled,config,sources,slo,public_name,push_hash,secret`

func scanMonitor(sc interface{ Scan(...any) error }) (Monitor, error) {
	var m Monitor
	var cfg, src string
	if err := sc.Scan(&m.ID, &m.Name, &m.Kind, &m.Target, &m.IntervalSec, &m.TimeoutSec, &m.ExpectStatus, &m.Keyword, &m.Enabled, &cfg, &src, &m.SLO, &m.PublicName, &m.PushHash, &m.Secret); err != nil {
		return m, err
	}
	json.Unmarshal([]byte(cfg), &m.Config)
	m.Sources = []string{}
	for _, x := range strings.Split(src, ",") {
		if x = strings.TrimSpace(x); x != "" {
			m.Sources = append(m.Sources, x)
		}
	}
	return m, nil
}

func (s *Store) Monitors() ([]Monitor, error) {
	rows, err := s.db.Query(`SELECT ` + monCols + ` FROM monitors ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Monitor{}
	for rows.Next() {
		m, err := scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) Monitor(id int64) (*Monitor, error) {
	m, err := scanMonitor(s.db.QueryRow(`SELECT `+monCols+` FROM monitors WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &m, err
}

// MonitorByPushHash finds the heartbeat monitor for a token hash.
func (s *Store) MonitorByPushHash(h string) (*Monitor, error) {
	if h == "" {
		return nil, nil
	}
	m, err := scanMonitor(s.db.QueryRow(`SELECT `+monCols+` FROM monitors WHERE push_hash=?`, h))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &m, err
}

func (s *Store) SaveMonitor(m *Monitor) error {
	cfg, _ := json.Marshal(m.Config)
	src := strings.Join(m.Sources, ",")
	if m.ID == 0 {
		r, err := s.db.Exec(`INSERT INTO monitors(name,kind,target,interval_sec,timeout_sec,expect_status,keyword,enabled,config,sources,slo,public_name,push_hash,secret,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			m.Name, m.Kind, m.Target, m.IntervalSec, m.TimeoutSec, m.ExpectStatus, m.Keyword, m.Enabled, string(cfg), src, m.SLO, m.PublicName, m.PushHash, m.Secret, time.Now().Unix())
		if err != nil {
			return err
		}
		m.ID, _ = r.LastInsertId()
		return nil
	}
	_, err := s.db.Exec(`UPDATE monitors SET name=?,kind=?,target=?,interval_sec=?,timeout_sec=?,expect_status=?,keyword=?,enabled=?,config=?,sources=?,slo=?,public_name=?,push_hash=?,secret=? WHERE id=?`,
		m.Name, m.Kind, m.Target, m.IntervalSec, m.TimeoutSec, m.ExpectStatus, m.Keyword, m.Enabled, string(cfg), src, m.SLO, m.PublicName, m.PushHash, m.Secret, m.ID)
	return err
}

func (s *Store) DeleteMonitor(id int64) error {
	for _, q := range []string{`DELETE FROM monitor_results WHERE monitor_id=?`, `DELETE FROM monitor_daily WHERE monitor_id=?`, `DELETE FROM monitors WHERE id=?`} {
		if _, err := s.db.Exec(q, id); err != nil {
			return err
		}
	}
	return nil
}

// AddMonitorResult stores a result and updates the daily rollup used for
// long-range uptime bars and SLOs.
func (s *Store) AddMonitorResult(id int64, r MonitorResult) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO monitor_results(monitor_id,ts,up,ms,detail,cert_days,source,loss,jitter,metrics) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		id, r.TS, r.Up, r.Ms, r.Detail, r.CertDays, r.Source, r.LossPct, r.JitterMs, metricsJSON(r.Metrics)); err != nil {
		tx.Rollback()
		return err
	}
	up := 0
	if r.Up {
		up = 1
	}
	if _, err := tx.Exec(`INSERT INTO monitor_daily(monitor_id,day,up,total,ms_sum) VALUES(?,?,?,1,?)
		ON CONFLICT(monitor_id,day) DO UPDATE SET up=up+excluded.up, total=total+1, ms_sum=ms_sum+excluded.ms_sum`, id, r.TS/86400, up, r.Ms); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Store) MonitorResults(id int64, since time.Time) ([]MonitorResult, error) {
	rows, err := s.db.Query(`SELECT ts,up,ms,detail,cert_days,source,loss,jitter,metrics FROM monitor_results WHERE monitor_id=? AND ts>=? ORDER BY ts`, id, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonitorResult{}
	for rows.Next() {
		var r MonitorResult
		if err := rows.Scan(&r.TS, &r.Up, &r.Ms, &r.Detail, &r.CertDays, &r.Source, &r.LossPct, &r.JitterMs, (*metricsCol)(&r.Metrics)); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type SourceStat struct {
	Source string
	Up     int
	Total  int
	MsSum  int64
}

// MonitorStats aggregates results since t per location in SQL.
func (s *Store) MonitorStats(id int64, since time.Time) ([]SourceStat, error) {
	rows, err := s.db.Query(`SELECT source, SUM(up), COUNT(*), SUM(ms) FROM monitor_results WHERE monitor_id=? AND ts>=? GROUP BY source`, id, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SourceStat
	for rows.Next() {
		var x SourceStat
		if err := rows.Scan(&x.Source, &x.Up, &x.Total, &x.MsSum); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// MonitorRecent returns the newest n results from one location, oldest first.
func (s *Store) MonitorRecent(id int64, source string, n int) ([]MonitorResult, error) {
	rows, err := s.db.Query(`SELECT ts,up,ms,detail,cert_days,source,loss,jitter,metrics FROM monitor_results WHERE monitor_id=? AND source=? ORDER BY ts DESC LIMIT ?`, id, source, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonitorResult{}
	for rows.Next() {
		var r MonitorResult
		if err := rows.Scan(&r.TS, &r.Up, &r.Ms, &r.Detail, &r.CertDays, &r.Source, &r.LossPct, &r.JitterMs, (*metricsCol)(&r.Metrics)); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// LastMonitorResult returns the newest result (any source), or nil.
func (s *Store) LastMonitorResult(id int64) (*MonitorResult, error) {
	var r MonitorResult
	err := s.db.QueryRow(`SELECT ts,up,ms,detail,cert_days,source,loss,jitter,metrics FROM monitor_results WHERE monitor_id=? ORDER BY ts DESC LIMIT 1`, id).
		Scan(&r.TS, &r.Up, &r.Ms, &r.Detail, &r.CertDays, &r.Source, &r.LossPct, &r.JitterMs, (*metricsCol)(&r.Metrics))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &r, err
}

type DayStat struct {
	Day   int64 `json:"day"` // unix day number
	Up    int   `json:"up"`
	Total int   `json:"total"`
	MsSum int64 `json:"-"`
}

func (s *Store) MonitorDaily(id int64, fromDay int64) ([]DayStat, error) {
	rows, err := s.db.Query(`SELECT day,up,total,ms_sum FROM monitor_daily WHERE monitor_id=? AND day>=? ORDER BY day`, id, fromDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DayStat{}
	for rows.Next() {
		var d DayStat
		if err := rows.Scan(&d.Day, &d.Up, &d.Total, &d.MsSum); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) PurgeMonitorResults(before time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM monitor_results WHERE ts<?`, before.Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM monitor_daily WHERE day<?`, time.Now().Add(-400*24*time.Hour).Unix()/86400)
	return err
}

// ---- status pages

type StatusPage struct {
	ID       int64   `json:"id"`
	Slug     string  `json:"slug"`
	Title    string  `json:"title"`
	Monitors []int64 `json:"monitors"`
	Enabled  bool    `json:"enabled"`
}

func (s *Store) StatusPages() ([]StatusPage, error) {
	rows, err := s.db.Query(`SELECT id,slug,title,monitors,enabled FROM status_pages ORDER BY title`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StatusPage{}
	for rows.Next() {
		var p StatusPage
		var ms string
		if err := rows.Scan(&p.ID, &p.Slug, &p.Title, &ms, &p.Enabled); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(ms), &p.Monitors)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) StatusPageBySlug(slug string) (*StatusPage, error) {
	var p StatusPage
	var ms string
	err := s.db.QueryRow(`SELECT id,slug,title,monitors,enabled FROM status_pages WHERE slug=?`, slug).Scan(&p.ID, &p.Slug, &p.Title, &ms, &p.Enabled)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	json.Unmarshal([]byte(ms), &p.Monitors)
	return &p, err
}

func (s *Store) SaveStatusPage(p *StatusPage) error {
	ms, _ := json.Marshal(p.Monitors)
	if p.ID == 0 {
		r, err := s.db.Exec(`INSERT INTO status_pages(slug,title,monitors,enabled,created_at) VALUES(?,?,?,?,?)`, p.Slug, p.Title, string(ms), p.Enabled, time.Now().Unix())
		if err != nil {
			return err
		}
		p.ID, _ = r.LastInsertId()
		return nil
	}
	_, err := s.db.Exec(`UPDATE status_pages SET slug=?,title=?,monitors=?,enabled=? WHERE id=?`, p.Slug, p.Title, string(ms), p.Enabled, p.ID)
	return err
}

func (s *Store) DeleteStatusPage(id int64) error {
	_, err := s.db.Exec(`DELETE FROM status_pages WHERE id=?`, id)
	return err
}

func metricsJSON(m map[string]float64) any {
	if len(m) == 0 {
		return nil
	}
	b, _ := json.Marshal(m)
	return string(b)
}

type metricsCol map[string]float64

func (c *metricsCol) Scan(v any) error {
	var b []byte
	switch x := v.(type) {
	case string:
		b = []byte(x)
	case []byte:
		b = x
	default:
		return nil
	}
	return json.Unmarshal(b, (*map[string]float64)(c))
}
