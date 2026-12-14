package integration

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

// Real deployment: needs Linux, root and a Docker daemon (run it inside a
// disposable Docker-in-Docker container, never against a real host).
func TestAppDeployRealDocker(t *testing.T) {
	if os.Getenv("RAYNODES_DOCKER_TESTS") != "1" || runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("set RAYNODES_DOCKER_TESTS=1 and run as root inside a disposable Docker-in-Docker container")
	}
	if exec.Command("docker", "info").Run() != nil {
		t.Skip("no docker daemon")
	}
	ops.AppsDir = filepath.Join(t.TempDir(), "apps")
	defer func() { ops.AppsDir = "/opt/raynodes-apps" }()
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	id, _ := e.node(ctx, "docker-host", ops.Policy{AllowDocker: true})
	nodocker, _ := e.node(ctx, "plain", ops.Policy{})

	var cat []struct{ ID string }
	if c := e.call("GET", "/api/apps/catalog", nil, &cat); c != 200 || len(cat) < 4 {
		t.Fatalf("catalogue: %d %v", c, cat)
	}
	deploy := func(node, app, project string, params map[string]string, pw string) (int, string, map[string]string) {
		var res struct {
			Job     struct{ ID int64 }
			Secrets map[string]string
		}
		c := e.call("POST", "/api/apps/deploy", map[string]any{"node": node, "app": app, "project": project, "params": params, "password": pw}, &res)
		if c != 200 {
			return c, "", nil
		}
		var st string
		waitFor(t, 5*time.Minute, "deploy job", func() bool {
			var all []struct {
				ID                    int64
				State, Result, Detail string
			}
			e.call("GET", "/api/jobs", nil, &all)
			for _, j := range all {
				if j.ID == res.Job.ID && (j.State == "succeeded" || j.State == "failed") {
					st = j.State + ": " + j.Result + j.Detail
					return true
				}
			}
			return false
		})
		return c, st, res.Secrets
	}
	if c, _, _ := deploy(id, "nginx", "site", nil, ""); c != 401 {
		t.Fatalf("deploy without password: %d", c)
	}
	for _, bad := range []map[string]string{{"HTTP_PORT": "99999"}, {"BIND": "1.2.3.4\nX=1"}} {
		if c, _, _ := deploy(id, "nginx", "site", bad, adminPW); c != 400 {
			t.Fatalf("accepted %v: %d", bad, c)
		}
	}
	if c, _, _ := deploy(id, "nginx", "Bad Name", nil, adminPW); c != 400 {
		t.Fatalf("accepted bad project name: %d", c)
	}
	_, st, _ := deploy(id, "nginx", "site", map[string]string{"HTTP_PORT": "18080"}, adminPW)
	t.Log(st)
	if !strings.HasPrefix(st, "succeeded") {
		t.Fatal(st)
	}
	// nginx answers on localhost only (the default bind).
	var resp *http.Response
	waitFor(t, 30*time.Second, "nginx", func() bool {
		r, err := http.Get("http://127.0.0.1:18080/")
		if err == nil {
			resp = r
		}
		return err == nil
	})
	resp.Body.Close()
	if resp.StatusCode != 403 && resp.StatusCode != 200 { // empty volume: 403 from nginx
		t.Fatalf("nginx status %d", resp.StatusCode)
	}
	if fi, err := os.Stat(filepath.Join(ops.AppsDir, "site", ".env")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf(".env: %v %v", fi, err)
	}
	// Same project name again is refused and leaves the running app alone.
	_, st, _ = deploy(id, "nginx", "site", map[string]string{"HTTP_PORT": "18081"}, adminPW)
	if !strings.Contains(st, "already exists") {
		t.Fatalf("redeploy: %s", st)
	}
	// Postgres with a generated password, shown once.
	_, st, secrets := deploy(id, "postgres", "db", map[string]string{"PG_PORT": "15432"}, adminPW)
	if !strings.HasPrefix(st, "succeeded") || len(secrets["POSTGRES_PASSWORD"]) != 48 {
		t.Fatalf("%s %v", st, secrets)
	}
	// The password is not stored in plain text in the job arguments.
	raw, _ := os.ReadFile(filepath.Join(e.dataDir, "raynodes.db"))
	wal, _ := os.ReadFile(filepath.Join(e.dataDir, "raynodes.db-wal"))
	if len(raw)+len(wal) == 0 {
		t.Fatal("database files not found")
	}
	if strings.Contains(string(raw)+string(wal), secrets["POSTGRES_PASSWORD"]) {
		t.Fatal("generated password stored in plain text")
	}
	// A device without Docker permission refuses.
	_, st, _ = deploy(nodocker, "redis", "cache", nil, adminPW)
	if !strings.Contains(st, "node policy") {
		t.Fatalf("%s", st)
	}
	for _, p := range []string{"site", "db"} {
		out, _ := exec.Command("docker", "compose", "-p", p, "down", "-v").CombinedOutput()
		fmt.Println(string(out))
	}
}
