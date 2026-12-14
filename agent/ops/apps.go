package ops

// app.deploy creates a new Compose project from a catalogue template the
// controller rendered: compose.yaml plus a .env (mode 0600) in a new
// directory under AppsDir, validated with `docker compose config` before
// `up -d`. It never overwrites an existing project directory.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

func init() { streams["app.deploy"] = appDeploy }

var (
	AppsDir  = "/opt/raynodes-apps"
	envKeyRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

type AppDeployArgs struct {
	Project string `json:"project"`
	Compose string `json:"compose"`
	Env     string `json:"env"`
}

func (a *AppDeployArgs) Validate() error {
	if !projectRE.MatchString(a.Project) {
		return errors.New("invalid project name (lowercase letters, digits, - and _)")
	}
	if len(a.Compose) == 0 || len(a.Compose) > 256<<10 || strings.ContainsRune(a.Compose, 0) {
		return errors.New("invalid compose file")
	}
	if len(a.Env) > 64<<10 || strings.ContainsRune(a.Env, 0) {
		return errors.New("invalid environment file")
	}
	for _, l := range strings.Split(a.Env, "\n") {
		if l == "" {
			continue
		}
		k, _, ok := strings.Cut(l, "=")
		if !ok || !envKeyRE.MatchString(k) {
			return errors.New("invalid environment file")
		}
	}
	return nil
}

func appDeploy(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a AppDeployArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, nil, err
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, nil, errors.New("docker is not installed")
	}
	if err := os.MkdirAll(AppsDir, 0o755); err != nil {
		return nil, nil, err
	}
	dir := filepath.Join(AppsDir, a.Project)
	if err := os.Mkdir(dir, 0o750); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, nil, errors.New("a project with this name already exists on the device")
		}
		return nil, nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(a.Env), 0o600); err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(a.Compose), 0o644); err != nil {
		cleanup()
		return nil, nil, err
	}
	base := []string{"compose", "-p", a.Project, "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml")}
	return nil, func(conn net.Conn) error {
		run := func(args ...string) error {
			cmd := exec.CommandContext(ctx, "docker", append(append([]string{}, base...), args...)...)
			cmd.Dir, cmd.Env = dir, baseEnv()
			cmd.Stdout, cmd.Stderr = conn, conn
			return cmd.Run()
		}
		fmt.Fprintln(conn, "validating compose file")
		if err := run("config", "--quiet"); err != nil {
			cleanup()
			fmt.Fprintf(conn, "\n[exit: %v]\n", err)
			return err
		}
		err := run("up", "-d", "--quiet-pull")
		fmt.Fprintf(conn, "\n[exit: %v]\n", errOrZero(err))
		return err
	}, nil
}
