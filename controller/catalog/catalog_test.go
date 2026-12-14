package catalog

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestTemplatesAreSafe(t *testing.T) {
	apps, err := Load()
	if err != nil || len(apps) < 4 {
		t.Fatalf("%d apps, %v", len(apps), err)
	}
	image := regexp.MustCompile(`(?m)^\s+image:\s*(\S+)`)
	for _, a := range apps {
		for _, bad := range []string{"privileged", "docker.sock", "network_mode: host", "pid: host", "cap_add", "devices:", "/:/"} {
			if strings.Contains(a.Compose, bad) {
				t.Errorf("%s uses %q", a.ID, bad)
			}
		}
		for _, m := range image.FindAllStringSubmatch(a.Compose, -1) {
			if !strings.Contains(m[1], ":") || strings.HasSuffix(m[1], ":latest") {
				t.Errorf("%s: image %s is not pinned to a version", a.ID, m[1])
			}
		}
		if !strings.Contains(a.Compose, "no-new-privileges") {
			t.Errorf("%s: missing no-new-privileges", a.ID)
		}
		for _, p := range a.Params {
			if p.Type == "bind" && p.Default != "127.0.0.1" {
				t.Errorf("%s: services must default to localhost", a.ID)
			}
		}
	}
}

func TestEnvValidation(t *testing.T) {
	a, _ := Get("postgres")
	env, used, err := a.Env(map[string]string{})
	if err != nil || len(used["POSTGRES_PASSWORD"]) != 48 || !strings.Contains(env, "BIND=127.0.0.1\n") {
		t.Fatalf("%q %v", env, err)
	}
	for _, bad := range []map[string]string{
		{"PG_PORT": "70000"}, {"PG_PORT": "1;rm"}, {"BIND": "localhost"}, {"BIND": "::1"},
		{"POSTGRES_USER": "a b"}, {"POSTGRES_USER": "x\nEVIL=1"}, {"POSTGRES_PASSWORD": "short"},
		{"POSTGRES_PASSWORD": "aaaaaaaaaaaaaaaa\nX=1"}, {"POSTGRES_PASSWORD": "aaaaaaaaaaaaaaaa${HOME}"},
	} {
		if _, _, err := a.Env(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	g, _ := Get("gitea")
	if _, _, err := g.Env(map[string]string{"HTTP_PORT": "2222"}); err == nil {
		t.Error("accepted the same port twice")
	}
}

// docker compose config parses each rendered template (when docker exists).
func TestComposeConfig(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	if exec.Command("docker", "compose", "version").Run() != nil {
		t.Skip("docker compose not available")
	}
	apps, _ := Load()
	for _, a := range apps {
		dir := t.TempDir()
		env, _, err := a.Env(nil)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(a.Compose), 0o644)
		os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600)
		out, err := exec.Command("docker", "compose", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml"), "config", "--quiet").CombinedOutput()
		if err != nil {
			t.Errorf("%s: %v %s", a.ID, err, out)
		}
	}
}
