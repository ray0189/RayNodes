package store

import (
	"database/sql"
	"time"
)

// Job states. queued → running → succeeded | failed | cancelled.
// A job found "running" at startup was interrupted; the engine requeues it
// if it has attempts left, otherwise marks it failed.
const (
	JobQueued    = "queued"
	JobRunning   = "running"
	JobSucceeded = "succeeded"
	JobFailed    = "failed"
	JobCancelled = "cancelled"
)

type Job struct {
	ID          int64   `json:"id"`
	Kind        string  `json:"kind"`
	NodeID      string  `json:"node_id"`
	Title       string  `json:"title"`
	Args        string  `json:"-"`
	State       string  `json:"state"`
	Progress    float64 `json:"progress"`
	Detail      string  `json:"detail"`
	Result      string  `json:"result"`
	Attempts    int     `json:"attempts"`
	MaxAttempts int     `json:"max_attempts"`
	TimeoutSec  int     `json:"timeout_sec"`
	CreatedBy   string  `json:"created_by"`
	CreatedAt   int64   `json:"created_at"`
	RunAfter    int64   `json:"run_after"`
	StartedAt   *int64  `json:"started_at"`
	FinishedAt  *int64  `json:"finished_at"`
}

const jobCols = `id,kind,node_id,title,args,state,progress,detail,result,attempts,max_attempts,timeout_sec,created_by,created_at,run_after,started_at,finished_at`

func scanJob(sc interface{ Scan(...any) error }) (Job, error) {
	var j Job
	err := sc.Scan(&j.ID, &j.Kind, &j.NodeID, &j.Title, &j.Args, &j.State, &j.Progress, &j.Detail, &j.Result, &j.Attempts, &j.MaxAttempts, &j.TimeoutSec, &j.CreatedBy, &j.CreatedAt, &j.RunAfter, &j.StartedAt, &j.FinishedAt)
	return j, err
}

func (s *Store) CreateJob(j *Job) error {
	r, err := s.db.Exec(`INSERT INTO jobs(kind,node_id,title,args,state,max_attempts,timeout_sec,created_by,created_at,run_after) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		j.Kind, j.NodeID, j.Title, j.Args, JobQueued, j.MaxAttempts, j.TimeoutSec, j.CreatedBy, j.CreatedAt, j.RunAfter)
	if err != nil {
		return err
	}
	j.ID, _ = r.LastInsertId()
	j.State = JobQueued
	return nil
}

func (s *Store) GetJob(id int64) (*Job, error) {
	j, err := scanJob(s.db.QueryRow(`SELECT `+jobCols+` FROM jobs WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &j, err
}

func (s *Store) Jobs(limit int) ([]Job, error) {
	rows, err := s.db.Query(`SELECT `+jobCols+` FROM jobs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ClaimJob moves the oldest due queued job to running (one statement, so
// two workers never take the same job).
func (s *Store) ClaimJob(now int64) (*Job, error) {
	j, err := scanJob(s.db.QueryRow(`UPDATE jobs SET state='running', attempts=attempts+1, started_at=?, detail=''
		WHERE id=(SELECT id FROM jobs WHERE state='queued' AND run_after<=? ORDER BY id LIMIT 1) RETURNING `+jobCols, now, now))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &j, err
}

func (s *Store) JobProgress(id int64, p float64, detail string) error {
	_, err := s.db.Exec(`UPDATE jobs SET progress=?, detail=? WHERE id=? AND state='running'`, p, detail, id)
	return err
}

// FinishJob sets a final state, or requeues for a retry when retryAt > 0.
func (s *Store) FinishJob(id int64, state, detail, result string, retryAt int64) error {
	if retryAt > 0 {
		_, err := s.db.Exec(`UPDATE jobs SET state='queued', run_after=?, detail=? WHERE id=? AND state='running'`, retryAt, detail, id)
		return err
	}
	_, err := s.db.Exec(`UPDATE jobs SET state=?, detail=?, result=?, finished_at=?, progress=CASE WHEN ?='succeeded' THEN 1 ELSE progress END WHERE id=? AND state IN ('running','queued')`,
		state, detail, result, time.Now().Unix(), state, id)
	return err
}

// RecoverJobs handles jobs left running by a stopped controller.
func (s *Store) RecoverJobs() (requeued, failed int64, err error) {
	r, err := s.db.Exec(`UPDATE jobs SET state='queued', detail='interrupted by a controller restart; retrying' WHERE state='running' AND attempts<max_attempts`)
	if err != nil {
		return
	}
	requeued, _ = r.RowsAffected()
	r, err = s.db.Exec(`UPDATE jobs SET state='failed', detail='interrupted by a controller restart', finished_at=? WHERE state='running'`, time.Now().Unix())
	if err != nil {
		return
	}
	failed, _ = r.RowsAffected()
	return
}

func (s *Store) PurgeJobs(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM jobs WHERE finished_at IS NOT NULL AND finished_at<?`, before.Unix())
	return err
}
