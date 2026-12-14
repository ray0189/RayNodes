package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/auth"
	"github.com/raynodes/raynodes/controller/store"
)

func TestBackupPlans(t *testing.T) {
	s := newTestServer(t)
	for _, id := range []string{"n1", "n2"} {
		s.Store.CreateNode(&store.Node{ID: id, Hostname: "h-" + id, PublicKey: []byte(id), CreatedAt: time.Now()})
	}
	h, _ := auth.HashPassword("admin-password-1", auth.DefaultParams)
	admin := &reqCtx{user: &store.User{ID: 1, Username: "root", Role: "admin", PasswordHash: h}}
	save := func(body string) (int, string) {
		w := httptest.NewRecorder()
		s.handleBackupPlanSave(w, httptest.NewRequest("POST", "/api/backups", strings.NewReader(body)), admin)
		return w.Code, w.Body.String()
	}
	const pw = `"password":"admin-password-1"`
	for body, want := range map[string]string{
		`{"name":"x","node_id":"n1","repository":"/srv/r","password_repo":"repo-password-12","config":{"paths":["etc"]},` + pw + `}`:                      "clean and absolute",
		`{"name":"x","node_id":"nX","repository":"/srv/r","password_repo":"repo-password-12","config":{"paths":["/etc"]},` + pw + `}`:                     "unknown device",
		`{"name":"x","node_id":"n1","repository":"sftp:-oProxyCommand=x@h:/p","password_repo":"repo-password-12","config":{"paths":["/etc"]},` + pw + `}`: "invalid sftp",
		`{"name":"x","node_id":"n1","repository":"/srv/r","config":{"paths":["/etc"]},` + pw + `}`:                                                        "repository password",
		`{"name":"x","node_id":"n1","repository":"/srv/r","password_repo":"repo-password-12","schedule":"bogus","config":{"paths":["/etc"]},` + pw + `}`:  "schedule",
		`{"name":"x","node_id":"n1","repository":"rest:https://u:p@rs/x","password_repo":"repo-password-12","config":{"paths":["/etc"]},` + pw + `}`:      "RESTIC_REST_USERNAME",
		`{"name":"x","node_id":"n1","repository":"/srv/r","password_repo":"repo-password-12","config":{"paths":["/etc"]},"password":"wrong"}`:             "re-authentication",
	} {
		if c, b := save(body); c < 400 || !strings.Contains(b, want) {
			t.Errorf("%s → %d %s (want %q)", body, c, b, want)
		}
	}
	c, b := save(`{"name":"web etc","node_id":"n1","repository":"s3:s3.example/bucket/web","password_repo":"repo-password-12","env":{"AWS_SECRET_ACCESS_KEY":"aws-secret-xyz"},"schedule":"0 3 * * *","config":{"paths":["/etc","/srv"],"keep":{"daily":7}},` + pw + `}`)
	if c != 200 || strings.Contains(b, "repo-password-12") || strings.Contains(b, "aws-secret-xyz") || strings.Contains(b, "sealed") {
		t.Fatalf("save: %d %s", c, b)
	}
	var p store.BackupPlan
	json.Unmarshal([]byte(b), &p)
	stored, _ := s.Store.BackupPlan(p.ID)
	if strings.Contains(stored.RepoSealed, "repo-password") {
		t.Fatal("credentials not sealed")
	}
	rc, err := s.planRepo(stored)
	if err != nil || rc.Password != "repo-password-12" || rc.Env["AWS_SECRET_ACCESS_KEY"] != "aws-secret-xyz" {
		t.Fatalf("unseal: %v %+v", err, rc)
	}
	// The sealed value is bound to its device: replaying it for another
	// device's plan fails.
	moved := *stored
	moved.NodeID = "n2"
	if _, err := s.planRepo(&moved); err == nil {
		t.Fatal("sealed credentials usable for another device")
	}
	id := itoa(int(p.ID))
	if c, b := save(`{"id":` + id + `,"name":"web etc","node_id":"n2","repository":"s3:s3.example/bucket/web","config":{"paths":["/etc"]},` + pw + `}`); c != 400 || !strings.Contains(b, "cannot be changed") {
		t.Fatalf("device change: %d %s", c, b)
	}
	if c, b := save(`{"id":` + id + `,"name":"web etc","node_id":"n1","repository":"s3:evil.example/b","config":{"paths":["/etc"]},` + pw + `}`); c != 400 || !strings.Contains(b, "repository password") {
		t.Fatalf("credentials followed a new repository: %d %s", c, b)
	}
	if c, b := save(`{"id":` + id + `,"name":"web etc 2","node_id":"n1","repository":"s3:s3.example/bucket/web","config":{"paths":["/etc"],"keep":{"daily":7}},` + pw + `}`); c != 200 {
		t.Fatalf("edit keeping credentials: %d %s", c, b)
	}
	if rc, _ := s.planRepo(func() *store.BackupPlan { p, _ := s.Store.BackupPlan(p.ID); return p }()); rc == nil || rc.Password != "repo-password-12" {
		t.Fatal("credentials lost on edit")
	}
	// Users without the backup capability on the device see nothing.
	viewer := &reqCtx{user: &store.User{ID: 2, Username: "v", Role: "viewer"}}
	w := httptest.NewRecorder()
	s.handleBackupPlans(w, httptest.NewRequest("GET", "/api/backups", nil), viewer)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("visible: %s", w.Body.String())
	}
	// One active run per plan.
	if _, err := s.enqueuePlanJob("backup.run", p.ID, "root", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.enqueuePlanJob("backup.run", p.ID, "root", "b"); err == nil {
		t.Fatal("second concurrent run queued")
	}
}

func TestReadFrames(t *testing.T) {
	a, b := net.Pipe()
	go func() {
		enc := json.NewEncoder(b)
		enc.Encode(ops.BackupFrame{P: 0.25, D: "a"})
		b.Write([]byte("not json\n"))
		enc.Encode(ops.BackupFrame{P: 0.75, D: "b"})
		enc.Encode(ops.BackupFrame{Done: true, Result: json.RawMessage(`{"snapshot_id":"abc"}`)})
	}()
	var ps []float64
	raw, err := readFrames(context.Background(), a, time.Second, func(p float64, d string) { ps = append(ps, p) })
	if err != nil || !strings.Contains(string(raw), "abc") || len(ps) != 2 {
		t.Fatalf("%s %v %v", raw, err, ps)
	}
	// Device goes away mid-stream.
	a, b = net.Pipe()
	go func() { json.NewEncoder(b).Encode(ops.BackupFrame{P: 0.1}); b.Close() }()
	if _, err := readFrames(context.Background(), a, time.Second, func(float64, string) {}); err == nil || !strings.Contains(err.Error(), "stopped responding") {
		t.Fatal(err)
	}
	// Idle timeout.
	a, _ = net.Pipe()
	if _, err := readFrames(context.Background(), a, 50*time.Millisecond, func(float64, string) {}); err == nil {
		t.Fatal("no timeout")
	}
	// Error frame.
	a, b = net.Pipe()
	go func() { json.NewEncoder(b).Encode(ops.BackupFrame{Done: true, Error: "disk full"}) }()
	if _, err := readFrames(context.Background(), a, time.Second, func(float64, string) {}); err == nil || err.Error() != "disk full" {
		t.Fatal(err)
	}
}
