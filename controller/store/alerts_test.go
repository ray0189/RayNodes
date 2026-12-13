package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Upgrading a v0.6.0 database (schema 8) keeps alert rules and alerts.
func TestMigration9KeepsRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := db.Exec(migrations[i]); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	db.Exec(`PRAGMA user_version=8`)
	db.Exec(`INSERT INTO alert_rules(name,kind,threshold,duration_sec,node_id,enabled) VALUES('Hot','temp',85,60,'n1',0)`)
	db.Exec(`INSERT INTO alerts(rule_id,node_id,opened_at,message) VALUES(4,'n1',100,'Hot on n1')`)
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rs, _ := s.AlertRules()
	if len(rs) != 4 || rs[3].Name != "Hot" || rs[3].Threshold != 85 || rs[3].Enabled || rs[3].Metric != "" || rs[3].ID != 4 {
		t.Fatalf("rules after upgrade: %+v", rs)
	}
	as, _ := s.Alerts(true, 10)
	if len(as) != 1 || as[0].Severity != "warning" || as[0].Suppressed != "" {
		t.Fatalf("alerts after upgrade: %+v", as)
	}
	r := AlertRule{Name: "CPU unusual", Kind: "anomaly", Threshold: 4, NodeID: "*", Enabled: true, Metric: "cpu", EscalateSec: 600}
	if err := s.SaveAlertRule(&r); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAlertRule(&AlertRule{Name: "x", Kind: "bogus"}); err == nil {
		t.Fatal("CHECK constraint lost")
	}
}

func TestAckEscalateMaintenance(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Unix(1_800_000_000, 0)
	id, _ := s.OpenAlert(1, "n", "m", "warning", "", now)
	if ok, _ := s.AckAlert(id, "alice", now); !ok {
		t.Fatal("ack failed")
	}
	if ok, _ := s.AckAlert(id, "bob", now); ok {
		t.Fatal("double ack")
	}
	if ok, _ := s.MarkEscalated(id, now); ok {
		t.Fatal("acked alert escalated")
	}
	id2, _ := s.OpenAlert(1, "n2", "m", "warning", "", now)
	if ok, _ := s.MarkEscalated(id2, now); !ok {
		t.Fatal("escalate failed")
	}
	if ok, _ := s.MarkEscalated(id2, now); ok {
		t.Fatal("escalated twice")
	}
	a, _ := s.GetAlert(id2)
	if a.Severity != "critical" || a.EscalatedAt == nil {
		t.Fatalf("%+v", a)
	}
	for i := 0; i < 3; i++ {
		s.AddMaintenance(&Maintenance{Name: fmt.Sprint(i), Scope: "*", StartsAt: now.Unix() + int64(i)*3600, EndsAt: now.Unix() + 7200 + int64(i)*3600})
	}
	ms, _ := s.Maintenances(now)
	s.EndMaintenance(ms[0].ID, now.Add(time.Minute)) // active: ends now
	s.EndMaintenance(ms[2].ID, now.Add(time.Minute)) // future: removed
	ms, _ = s.Maintenances(now.Add(2 * time.Minute))
	if len(ms) != 1 || ms[0].Name != "1" {
		t.Fatalf("%+v", ms)
	}
}
