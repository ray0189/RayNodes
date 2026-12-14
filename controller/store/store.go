// Package store is the controller's SQLite (WAL) persistence layer.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

type Store struct{ db *sql.DB }

var migrations = []string{
	`CREATE TABLE users(
		id INTEGER PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
		created_at INTEGER NOT NULL,
		disabled INTEGER NOT NULL DEFAULT 0);
	CREATE TABLE sessions(
		token_hash BLOB PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		csrf TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		last_seen INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		ip TEXT);
	CREATE TABLE nodes(
		id TEXT PRIMARY KEY,
		hostname TEXT NOT NULL,
		public_key BLOB NOT NULL,
		fingerprint TEXT NOT NULL,
		cert_serial TEXT NOT NULL,
		prev_cert_serial TEXT NOT NULL DEFAULT '',
		cert_not_after INTEGER NOT NULL,
		status TEXT NOT NULL CHECK(status IN ('active','revoked')),
		created_at INTEGER NOT NULL,
		approved_by TEXT NOT NULL,
		revoked_at INTEGER,
		os TEXT NOT NULL DEFAULT '',
		arch TEXT NOT NULL DEFAULT '',
		agent_version TEXT NOT NULL DEFAULT '',
		last_seen INTEGER);
	CREATE TABLE metrics(
		node_id TEXT NOT NULL, ts INTEGER NOT NULL, data TEXT NOT NULL,
		PRIMARY KEY(node_id, ts)) WITHOUT ROWID;
	CREATE TABLE audit_log(
		id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL,
		action TEXT NOT NULL, target TEXT NOT NULL, outcome TEXT NOT NULL,
		detail TEXT NOT NULL, ip TEXT NOT NULL);
	CREATE INDEX audit_ts ON audit_log(ts);`,
	`ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';
	ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE users ADD COLUMN webauthn_handle BLOB;
	CREATE TABLE recovery_codes(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, code_hash BLOB NOT NULL, PRIMARY KEY(user_id, code_hash));
	CREATE TABLE passkeys(id BLOB PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, data TEXT NOT NULL, created_at INTEGER NOT NULL, last_used INTEGER);
	CREATE TABLE grants(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, node_id TEXT NOT NULL, caps TEXT NOT NULL, PRIMARY KEY(user_id, node_id));
	CREATE TABLE forwards(id TEXT PRIMARY KEY, name TEXT NOT NULL, src_node TEXT NOT NULL, listen_port INTEGER NOT NULL, dst_node TEXT NOT NULL, target TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(src_node, listen_port));
	CREATE TABLE alert_rules(id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('offline','cpu','mem','disk','swap','temp')), threshold REAL NOT NULL, duration_sec INTEGER NOT NULL, node_id TEXT NOT NULL DEFAULT '*', enabled INTEGER NOT NULL DEFAULT 1);
	CREATE TABLE alerts(id INTEGER PRIMARY KEY, rule_id INTEGER NOT NULL, node_id TEXT NOT NULL, opened_at INTEGER NOT NULL, resolved_at INTEGER, message TEXT NOT NULL);
	CREATE INDEX alerts_open ON alerts(resolved_at);
	CREATE TABLE tasks(id INTEGER PRIMARY KEY, name TEXT NOT NULL, schedule TEXT NOT NULL, command TEXT NOT NULL, nodes TEXT NOT NULL, timeout_sec INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, last_run INTEGER);
	CREATE TABLE task_runs(id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL, node_id TEXT NOT NULL, started_at INTEGER NOT NULL, duration_ms INTEGER NOT NULL, exit_code INTEGER NOT NULL, output TEXT NOT NULL, error TEXT NOT NULL);
	CREATE INDEX task_runs_task ON task_runs(task_id, id);
	CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
	INSERT INTO alert_rules(name,kind,threshold,duration_sec) VALUES ('Node offline','offline',0,300),('Disk almost full','disk',90,300),('Memory exhausted','mem',95,600);`,
	// 3: pre-authorised, single-use enrolment tokens (only a hash is stored).
	`CREATE TABLE enrol_tokens(
		id TEXT PRIMARY KEY,
		hash BLOB NOT NULL UNIQUE,
		mode TEXT NOT NULL,
		created_by TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at INTEGER,
		node_id TEXT NOT NULL DEFAULT '',
		used_ip TEXT NOT NULL DEFAULT ''
	);`,
	// 4: Cloudflare resources RayNodes created (so it only ever removes its own).
	`CREATE TABLE cf_managed(
		id INTEGER PRIMARY KEY,
		kind TEXT NOT NULL,
		account_id TEXT NOT NULL,
		tunnel_id TEXT NOT NULL,
		zone_id TEXT NOT NULL DEFAULT '',
		record_id TEXT NOT NULL DEFAULT '',
		hostname TEXT NOT NULL,
		service TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);`,
	// 5: uptime monitors
	`CREATE TABLE monitors(
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		kind TEXT NOT NULL,
		target TEXT NOT NULL,
		interval_sec INTEGER NOT NULL,
		timeout_sec INTEGER NOT NULL,
		expect_status INTEGER NOT NULL DEFAULT 0,
		keyword TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE monitor_results(
		monitor_id INTEGER NOT NULL,
		ts INTEGER NOT NULL,
		up INTEGER NOT NULL,
		ms INTEGER NOT NULL,
		detail TEXT NOT NULL DEFAULT '',
		cert_days INTEGER
	);
	CREATE INDEX monitor_results_idx ON monitor_results(monitor_id, ts);`,
	// 6: tiered compressed time series (tsdb)
	`CREATE TABLE series(
		node_id TEXT NOT NULL,
		tier INTEGER NOT NULL,
		ts INTEGER NOT NULL,
		data BLOB NOT NULL,
		PRIMARY KEY(node_id, tier, ts)
	) WITHOUT ROWID;
	CREATE TABLE series_dirty(
		node_id TEXT NOT NULL,
		tier INTEGER NOT NULL,
		ts INTEGER NOT NULL,
		PRIMARY KEY(node_id, tier, ts)
	) WITHOUT ROWID;`,
	// Collected logs with a trigram full-text index for substring search.
	`CREATE TABLE logs(
		id INTEGER PRIMARY KEY,
		node_id TEXT NOT NULL,
		ts INTEGER NOT NULL,
		prio INTEGER NOT NULL,
		unit TEXT NOT NULL DEFAULT '',
		ident TEXT NOT NULL DEFAULT '',
		msg TEXT NOT NULL
	);
	CREATE INDEX logs_node_ts ON logs(node_id, ts);
	CREATE INDEX logs_ts ON logs(ts);
	CREATE VIRTUAL TABLE logs_fts USING fts5(msg, content='logs', content_rowid='id', tokenize='trigram');
	CREATE TRIGGER logs_ai AFTER INSERT ON logs BEGIN
		INSERT INTO logs_fts(rowid, msg) VALUES (new.id, new.msg);
	END;
	CREATE TRIGGER logs_ad AFTER DELETE ON logs BEGIN
		INSERT INTO logs_fts(logs_fts, rowid, msg) VALUES('delete', old.id, old.msg);
	END;`,
	// 8: monitor types, probe locations, SLOs, heartbeats, status pages
	`ALTER TABLE monitors ADD COLUMN config TEXT NOT NULL DEFAULT '{}';
	ALTER TABLE monitors ADD COLUMN sources TEXT NOT NULL DEFAULT '';
	ALTER TABLE monitors ADD COLUMN slo REAL NOT NULL DEFAULT 0;
	ALTER TABLE monitors ADD COLUMN public_name TEXT NOT NULL DEFAULT '';
	ALTER TABLE monitors ADD COLUMN push_hash TEXT NOT NULL DEFAULT '';
	CREATE UNIQUE INDEX monitors_push ON monitors(push_hash) WHERE push_hash != '';
	ALTER TABLE monitor_results ADD COLUMN source TEXT NOT NULL DEFAULT '';
	ALTER TABLE monitor_results ADD COLUMN loss REAL;
	ALTER TABLE monitor_results ADD COLUMN jitter REAL;
	CREATE INDEX monitor_results_src ON monitor_results(monitor_id, source, ts);
	CREATE TABLE monitor_daily(
		monitor_id INTEGER NOT NULL,
		day INTEGER NOT NULL,
		up INTEGER NOT NULL,
		total INTEGER NOT NULL,
		ms_sum INTEGER NOT NULL,
		PRIMARY KEY(monitor_id, day)
	) WITHOUT ROWID;
	INSERT INTO monitor_daily(monitor_id,day,up,total,ms_sum)
		SELECT monitor_id, ts/86400, SUM(up), COUNT(*), SUM(ms) FROM monitor_results GROUP BY monitor_id, ts/86400;
	CREATE TABLE status_pages(
		id INTEGER PRIMARY KEY,
		slug TEXT UNIQUE NOT NULL,
		title TEXT NOT NULL,
		monitors TEXT NOT NULL DEFAULT '[]',
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL
	);`,
	// 9: anomaly/forecast rules, escalation, acknowledgement, suppression,
	// maintenance windows and incidents
	`CREATE TABLE alert_rules_v9(
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		kind TEXT NOT NULL CHECK(kind IN ('offline','cpu','mem','disk','swap','temp','anomaly','forecast')),
		threshold REAL NOT NULL,
		duration_sec INTEGER NOT NULL,
		node_id TEXT NOT NULL DEFAULT '*',
		enabled INTEGER NOT NULL DEFAULT 1,
		metric TEXT NOT NULL DEFAULT '',
		escalate_sec INTEGER NOT NULL DEFAULT 0);
	INSERT INTO alert_rules_v9(id,name,kind,threshold,duration_sec,node_id,enabled)
		SELECT id,name,kind,threshold,duration_sec,node_id,enabled FROM alert_rules;
	DROP TABLE alert_rules;
	ALTER TABLE alert_rules_v9 RENAME TO alert_rules;
	ALTER TABLE alerts ADD COLUMN severity TEXT NOT NULL DEFAULT 'warning';
	ALTER TABLE alerts ADD COLUMN suppressed TEXT NOT NULL DEFAULT '';
	ALTER TABLE alerts ADD COLUMN acked_by TEXT NOT NULL DEFAULT '';
	ALTER TABLE alerts ADD COLUMN acked_at INTEGER;
	ALTER TABLE alerts ADD COLUMN escalated_at INTEGER;
	CREATE TABLE maintenance(
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		scope TEXT NOT NULL,
		starts_at INTEGER NOT NULL,
		ends_at INTEGER NOT NULL,
		created_by TEXT NOT NULL,
		created_at INTEGER NOT NULL);
	CREATE INDEX maintenance_end ON maintenance(ends_at);
	CREATE TABLE incidents(
		id INTEGER PRIMARY KEY,
		opened_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		resolved_at INTEGER,
		title TEXT NOT NULL,
		data TEXT NOT NULL);
	CREATE INDEX incidents_open ON incidents(resolved_at);
	CREATE INDEX incidents_opened ON incidents(opened_at);`,
	// 10: security monitoring (file integrity, SSH logins), dashboards
	`CREATE TABLE fim_state(
		node_id TEXT NOT NULL,
		path TEXT NOT NULL,
		sha256 TEXT NOT NULL,
		size INTEGER NOT NULL,
		mode TEXT NOT NULL,
		uid INTEGER NOT NULL,
		gid INTEGER NOT NULL,
		mtime INTEGER NOT NULL,
		PRIMARY KEY(node_id, path)) WITHOUT ROWID;
	CREATE TABLE security_events(
		id INTEGER PRIMARY KEY,
		node_id TEXT NOT NULL,
		ts INTEGER NOT NULL,
		kind TEXT NOT NULL,
		subject TEXT NOT NULL,
		detail TEXT NOT NULL);
	CREATE INDEX security_events_node ON security_events(node_id, ts);
	CREATE INDEX security_events_ts ON security_events(ts);
	CREATE TABLE ssh_sources(
		node_id TEXT NOT NULL,
		user TEXT NOT NULL,
		ip TEXT NOT NULL,
		first_seen INTEGER NOT NULL,
		last_seen INTEGER NOT NULL,
		count INTEGER NOT NULL,
		PRIMARY KEY(node_id, user, ip)) WITHOUT ROWID;
	CREATE TABLE dashboards(
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		owner TEXT NOT NULL,
		shared INTEGER NOT NULL DEFAULT 0,
		spec TEXT NOT NULL,
		updated_at INTEGER NOT NULL);
	ALTER TABLE monitors ADD COLUMN secret TEXT NOT NULL DEFAULT '';
	ALTER TABLE monitor_results ADD COLUMN metrics TEXT;`,
	// 11: background jobs
	`CREATE TABLE jobs(
		id INTEGER PRIMARY KEY,
		kind TEXT NOT NULL,
		node_id TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL,
		args TEXT NOT NULL DEFAULT '{}',
		state TEXT NOT NULL,
		progress REAL NOT NULL DEFAULT 0,
		detail TEXT NOT NULL DEFAULT '',
		result TEXT NOT NULL DEFAULT '',
		attempts INTEGER NOT NULL DEFAULT 0,
		max_attempts INTEGER NOT NULL DEFAULT 1,
		timeout_sec INTEGER NOT NULL,
		created_by TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		run_after INTEGER NOT NULL DEFAULT 0,
		started_at INTEGER,
		finished_at INTEGER);
	CREATE INDEX jobs_state ON jobs(state, run_after);
	CREATE INDEX jobs_created ON jobs(created_at);`,
	// 12: backup plans
	`CREATE TABLE backup_plans(
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		node_id TEXT NOT NULL,
		repo_display TEXT NOT NULL,
		repo_sealed TEXT NOT NULL,
		config TEXT NOT NULL,
		schedule TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 1,
		created_by TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		last_run_at INTEGER,
		last_ok_at INTEGER,
		last_status TEXT NOT NULL DEFAULT '',
		last_snapshot TEXT NOT NULL DEFAULT '',
		last_detail TEXT NOT NULL DEFAULT '');`,
	// 13: vulnerability matching
	`CREATE TABLE vuln_scans(
		node_id TEXT PRIMARY KEY,
		at INTEGER NOT NULL,
		ecosystem TEXT NOT NULL,
		packages INTEGER NOT NULL,
		findings INTEGER NOT NULL,
		status TEXT NOT NULL,
		detail TEXT NOT NULL DEFAULT '');
	CREATE TABLE vuln_findings(
		node_id TEXT NOT NULL,
		source TEXT NOT NULL,
		version TEXT NOT NULL,
		vuln_id TEXT NOT NULL,
		cves TEXT NOT NULL,
		severity TEXT NOT NULL,
		score REAL NOT NULL,
		fixed TEXT NOT NULL,
		summary TEXT NOT NULL,
		pkgs TEXT NOT NULL,
		first_seen INTEGER NOT NULL,
		last_seen INTEGER NOT NULL,
		PRIMARY KEY(node_id, source, vuln_id));
	CREATE TABLE osv_cache(
		id TEXT PRIMARY KEY,
		data TEXT NOT NULL,
		fetched_at INTEGER NOT NULL);`,
	// 14: antivirus
	`CREATE TABLE av_policies(
		node_id TEXT PRIMARY KEY,
		paths TEXT NOT NULL,
		schedule TEXT NOT NULL DEFAULT '',
		max_file_mib INTEGER NOT NULL DEFAULT 100,
		auto_quarantine INTEGER NOT NULL DEFAULT 0,
		updated_by TEXT NOT NULL,
		updated_at INTEGER NOT NULL);
	CREATE TABLE av_scans(
		id INTEGER PRIMARY KEY,
		node_id TEXT NOT NULL,
		at INTEGER NOT NULL,
		paths TEXT NOT NULL,
		status TEXT NOT NULL,
		detections TEXT NOT NULL,
		detail TEXT NOT NULL,
		seconds INTEGER NOT NULL);
	CREATE INDEX av_scans_node ON av_scans(node_id, at);`,
	// 15: update schedules and history
	`CREATE TABLE update_schedules(
		id INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		nodes TEXT NOT NULL,
		schedule TEXT NOT NULL DEFAULT '',
		security_only INTEGER NOT NULL DEFAULT 1,
		reboot TEXT NOT NULL DEFAULT 'never',
		enabled INTEGER NOT NULL DEFAULT 1,
		created_by TEXT NOT NULL,
		updated_at INTEGER NOT NULL);
	CREATE TABLE update_history(
		id INTEGER PRIMARY KEY,
		node_id TEXT NOT NULL,
		at INTEGER NOT NULL,
		ok INTEGER NOT NULL,
		upgraded INTEGER NOT NULL,
		rebooted INTEGER NOT NULL,
		reboot_pending INTEGER NOT NULL,
		detail TEXT NOT NULL,
		schedule_id INTEGER);
	CREATE INDEX update_history_node ON update_history(node_id, at);`,
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// ---- users & sessions

type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         string
	Disabled     bool
}

func (s *Store) CreateUser(username, hash, role string) error {
	_, err := s.db.Exec(`INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)`, username, hash, role, time.Now().Unix())
	return err
}

func (s *Store) CountUsers() (n int, err error) {
	err = s.db.QueryRow(`SELECT count(*) FROM users`).Scan(&n)
	return
}

func scanUser(r *sql.Row) (*User, error) {
	u := &User{}
	if err := r.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return u, nil
}

func (s *Store) UserByName(name string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT id,username,password_hash,role,disabled FROM users WHERE username=?`, name))
}

func (s *Store) UserByID(id int64) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT id,username,password_hash,role,disabled FROM users WHERE id=?`, id))
}

type Session struct {
	UserID    int64
	CSRF      string
	LastSeen  time.Time
	ExpiresAt time.Time
}

func (s *Store) CreateSession(hash []byte, userID int64, csrf string, now, expires time.Time, ip string) error {
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash,user_id,csrf,created_at,last_seen,expires_at,ip) VALUES(?,?,?,?,?,?,?)`,
		hash, userID, csrf, now.Unix(), now.Unix(), expires.Unix(), ip)
	return err
}

func (s *Store) GetSession(hash []byte) (*Session, error) {
	var ss Session
	var last, exp int64
	err := s.db.QueryRow(`SELECT user_id,csrf,last_seen,expires_at FROM sessions WHERE token_hash=?`, hash).Scan(&ss.UserID, &ss.CSRF, &last, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	ss.LastSeen, ss.ExpiresAt = time.Unix(last, 0), time.Unix(exp, 0)
	return &ss, err
}

func (s *Store) TouchSession(hash []byte, now time.Time) error {
	_, err := s.db.Exec(`UPDATE sessions SET last_seen=? WHERE token_hash=?`, now.Unix(), hash)
	return err
}

func (s *Store) DeleteSession(hash []byte) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, hash)
	return err
}

func (s *Store) PruneSessions(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at<?`, now.Unix())
	return err
}

// ---- nodes

type Node struct {
	ID             string     `json:"id"`
	Hostname       string     `json:"hostname"`
	PublicKey      []byte     `json:"-"`
	Fingerprint    string     `json:"fingerprint"`
	CertSerial     string     `json:"-"`
	PrevCertSerial string     `json:"-"`
	CertNotAfter   time.Time  `json:"cert_not_after"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"created_at"`
	ApprovedBy     string     `json:"approved_by"`
	OS             string     `json:"os"`
	Arch           string     `json:"arch"`
	AgentVersion   string     `json:"agent_version"`
	LastSeen       *time.Time `json:"last_seen"`
}

const nodeCols = `id,hostname,public_key,fingerprint,cert_serial,prev_cert_serial,cert_not_after,status,created_at,approved_by,os,arch,agent_version,last_seen`

type scanner interface{ Scan(...any) error }

func scanNode(r scanner) (*Node, error) {
	n := &Node{}
	var notAfter, created int64
	var last sql.NullInt64
	if err := r.Scan(&n.ID, &n.Hostname, &n.PublicKey, &n.Fingerprint, &n.CertSerial, &n.PrevCertSerial, &notAfter, &n.Status, &created, &n.ApprovedBy, &n.OS, &n.Arch, &n.AgentVersion, &last); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	n.CertNotAfter, n.CreatedAt = time.Unix(notAfter, 0), time.Unix(created, 0)
	if last.Valid {
		t := time.Unix(last.Int64, 0)
		n.LastSeen = &t
	}
	return n, nil
}

func (s *Store) CreateNode(n *Node) error {
	_, err := s.db.Exec(`INSERT INTO nodes(id,hostname,public_key,fingerprint,cert_serial,cert_not_after,status,created_at,approved_by,os,arch,agent_version) VALUES(?,?,?,?,?,?,'active',?,?,?,?,?)`,
		n.ID, n.Hostname, n.PublicKey, n.Fingerprint, n.CertSerial, n.CertNotAfter.Unix(), n.CreatedAt.Unix(), n.ApprovedBy, n.OS, n.Arch, n.AgentVersion)
	return err
}

func (s *Store) ActiveNodeWithKey(pub []byte) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM nodes WHERE public_key=? AND status='active'`, pub).Scan(&n)
	return n > 0, err
}

func (s *Store) GetNode(id string) (*Node, error) {
	return scanNode(s.db.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE id=?`, id))
}

func (s *Store) ListNodes() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT ` + nodeCols + ` FROM nodes WHERE status='active' ORDER BY hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) RevokeNode(id string, now time.Time) error {
	res, err := s.db.Exec(`UPDATE nodes SET status='revoked', revoked_at=?, cert_serial='', prev_cert_serial='' WHERE id=? AND status='active'`, now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateCert installs a new serial, keeping the previous one valid so a node
// that missed the renewal response is not locked out.
func (s *Store) RotateCert(id, serial string, notAfter time.Time) error {
	_, err := s.db.Exec(`UPDATE nodes SET prev_cert_serial=cert_serial, cert_serial=?, cert_not_after=? WHERE id=? AND status='active'`, serial, notAfter.Unix(), id)
	return err
}

func (s *Store) UpdateNodeSeen(id string, now time.Time, os, arch, ver, hostname string) error {
	_, err := s.db.Exec(`UPDATE nodes SET last_seen=?, os=CASE WHEN ?='' THEN os ELSE ? END, arch=CASE WHEN ?='' THEN arch ELSE ? END, agent_version=CASE WHEN ?='' THEN agent_version ELSE ? END WHERE id=?`,
		now.Unix(), os, os, arch, arch, ver, ver, id)
	return err
}

// ---- metrics

func (s *Store) InsertMetrics(nodeID string, ts time.Time, data string) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO metrics(node_id,ts,data) VALUES(?,?,?)`, nodeID, ts.Unix(), data)
	return err
}

func (s *Store) QueryMetrics(nodeID string, since time.Time, limit int) ([]string, error) {
	rows, err := s.db.Query(`SELECT data FROM metrics WHERE node_id=? AND ts>=? ORDER BY ts LIMIT ?`, nodeID, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) PruneMetrics(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM metrics WHERE ts<?`, before.Unix())
	return err
}

// ---- audit

type AuditEntry struct {
	TS      time.Time `json:"ts"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Outcome string    `json:"outcome"`
	Detail  string    `json:"detail"`
	IP      string    `json:"ip"`
}

func (s *Store) Audit(e AuditEntry) error {
	_, err := s.db.Exec(`INSERT INTO audit_log(ts,actor,action,target,outcome,detail,ip) VALUES(?,?,?,?,?,?,?)`,
		e.TS.Unix(), e.Actor, e.Action, e.Target, e.Outcome, e.Detail, e.IP)
	return err
}

func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query(`SELECT ts,actor,action,target,outcome,detail,ip FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&ts, &e.Actor, &e.Action, &e.Target, &e.Outcome, &e.Detail, &e.IP); err != nil {
			return nil, err
		}
		e.TS = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}
