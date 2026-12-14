package server

// App catalogue (module "apps"): deploys a template compiled into the
// controller (see controller/catalog) as a new Compose project on a device
// that allows Docker. Deploying is an administrator action with
// re-authentication; parameter values reach the device only in the
// project's .env file. The .env travels in the job's arguments sealed
// (AES-256-GCM) to the target device, because job arguments are stored.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/catalog"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
)

var appProjectRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type appJobArgs struct {
	App       string `json:"app"`
	Project   string `json:"project"`
	EnvSealed string `json:"env_sealed"`
}

func appEnvPurpose(node string) string { return "app-env:" + node }

func init() {
	jobKinds["apps.deploy"] = jobKind{Module: "apps", MaxAttempts: 1, Timeout: 30 * time.Minute,
		Run: func(ctx context.Context, s *Server, j store.Job, report jobReport) (string, error) {
			var a appJobArgs
			if json.Unmarshal([]byte(j.Args), &a) != nil {
				return "", permanent(errors.New("invalid job"))
			}
			app, err := catalog.Get(a.App)
			if err != nil {
				return "", permanent(err)
			}
			env, err := s.unseal(a.EnvSealed, appEnvPurpose(j.NodeID))
			if err != nil {
				return "", permanent(errors.New("the deployment settings cannot be decrypted"))
			}
			report(0.1, "writing the project and pulling images")
			conn, _, err := s.nodeOp(ctx, j.NodeID, j.CreatedBy, "app.deploy", ops.AppDeployArgs{Project: a.Project, Compose: app.Compose, Env: env}, 2*time.Minute)
			if err != nil {
				return "", permanent(err)
			}
			out, err := readTextStream(ctx, conn, 20*time.Minute, func(l string) { report(0.5, clip(l, 200)) })
			if err != nil {
				return "", permanent(fmt.Errorf("%v: %s", err, clip(lastLines(out, 8), 1500)))
			}
			return fmt.Sprintf("%s %s deployed as project %q in %s/%s", app.Name, app.Version, a.Project, ops.AppsDir, a.Project), nil
		}}
}

func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	apps, err := catalog.Load()
	if err != nil {
		writeErr(w, 500, "catalogue unavailable")
		return
	}
	writeJSON(w, 200, apps)
}

func (s *Server) handleAppDeploy(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Node    string            `json:"node"`
		App     string            `json:"app"`
		Project string            `json:"project"`
		Params  map[string]string `json:"params"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.can(rc.user, req.Node, protocol.CapDocker) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	app, err := catalog.Get(req.App)
	if err != nil {
		writeErr(w, 404, "no such app")
		return
	}
	req.Project = strings.TrimSpace(req.Project)
	if !appProjectRE.MatchString(req.Project) {
		writeErr(w, 400, "project name: lowercase letters, digits, - and _ (max 64)")
		return
	}
	env, used, err := app.Env(req.Params)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	sealed, err := s.seal(env, appEnvPurpose(req.Node))
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	j, err := s.enqueueJob("apps.deploy", req.Node, fmt.Sprintf("Deploy %s as %s on %s", app.Name, req.Project, s.hostname(req.Node)), rc.user.Username,
		appJobArgs{App: app.ID, Project: req.Project, EnvSealed: sealed})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Generated passwords are shown once, to the administrator who deployed.
	secrets := map[string]string{}
	for _, p := range app.Params {
		if p.Type == "password" {
			secrets[p.Key] = used[p.Key]
		}
	}
	s.audit(rc.user.Username, "apps.deploy", req.Node, "success", app.ID+" as "+req.Project, rc.ip)
	writeJSON(w, 200, map[string]any{"job": j, "secrets": secrets})
}
