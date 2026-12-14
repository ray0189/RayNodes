package server

// Optional modules. Each feature beyond the core (devices, metrics, alerts,
// users, audit, settings) can be turned off for the whole installation. A
// disabled module serves no API routes (404), runs no node operations and
// runs no background work. Everything is enabled by default so upgrades keep
// existing behaviour. Node-side policy (capabilities) still applies on top:
// enabling a module never grants a capability a node refuses.

import (
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type moduleDef struct {
	ID, Name, Desc string
	Paths          []string // API path prefixes
	OpPrefixes     []string // node operations (exact name or "prefix.")
}

var moduleDefs = []moduleDef{
	{"docker", "Docker and Compose", "Containers, images, volumes, networks and stacks.", nil, []string{"docker."}},
	{"files", "File manager", "Browse, edit, upload and download files within node-policy roots.", []string{"/api/nodes/{id}/download", "/api/nodes/{id}/upload", "/api/files/"}, []string{"files."}},
	{"terminal", "Terminal and commands", "Interactive shells and one-off commands.", nil, []string{"terminal", "exec.run"}},
	{"packages", "Package updates", "List and apply operating-system updates.", nil, []string{"pkg."}},
	{"services", "Services and logs on demand", "systemd services and journal viewing.", nil, []string{"svc.", "logs.journal", "logs.follow"}},
	{"logs", "Central logs", "Collect, search and retain device logs.", []string{"/api/logs"}, nil},
	{"uptime", "Uptime and integrations", "Synthetic checks, heartbeats, status pages, app integrations.", []string{"/api/monitors", "/api/push/", "/api/status-pages", "/api/public/status/"}, []string{"net.probe"}},
	{"automation", "Automation", "Scheduled commands.", []string{"/api/tasks"}, nil},
	{"forwarding", "Port forwarding", "Authorised, destination-restricted forwards.", []string{"/api/forwards"}, []string{"fwd."}},
	{"cloudflare", "Cloudflare publishing", "Tunnels and DNS.", []string{"/api/cloudflare"}, nil},
	{"security", "Security monitoring", "File integrity and SSH login monitoring.", []string{"/api/security/"}, []string{"sec."}},
	{"servicemap", "Service map", "Connections between processes and devices.", []string{"/api/servicemap"}, []string{"sys.connections"}},
	{"dashboards", "Custom dashboards", "Saved chart layouts.", []string{"/api/dashboards"}, nil},
	{"backups", "Backups", "Encrypted, deduplicated restic backups, verification and restores.", []string{"/api/backups"}, []string{"backup."}},
	{"prometheus", "Prometheus export", "Token-protected metrics endpoint.", []string{"/api/metrics/prometheus", "/api/metrics-export"}, nil},
}

const settingModules = "modules_disabled"

type moduleState struct {
	mu       sync.Mutex
	disabled map[string]bool
	loaded   time.Time
}

func knownModule(id string) bool {
	for _, m := range moduleDefs {
		if m.ID == id {
			return true
		}
	}
	return false
}

func (s *Server) disabledModules() map[string]bool {
	ms := &s.modules
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.disabled == nil || time.Since(ms.loaded) > 10*time.Second {
		d := map[string]bool{}
		for _, id := range strings.Split(s.Store.Setting(settingModules, ""), ",") {
			if id = strings.TrimSpace(id); knownModule(id) {
				d[id] = true
			}
		}
		ms.disabled, ms.loaded = d, time.Now()
	}
	return ms.disabled
}

func (s *Server) modOn(id string) bool { return !s.disabledModules()[id] }

func (s *Server) setDisabledModules(ids []string) error {
	clean := []string{}
	for _, id := range ids {
		if knownModule(id) {
			clean = append(clean, id)
		}
	}
	sort.Strings(clean)
	if err := s.Store.SetSetting(settingModules, strings.Join(clean, ",")); err != nil {
		return err
	}
	s.modules.mu.Lock()
	s.modules.disabled = nil
	s.modules.mu.Unlock()
	return nil
}

// moduleOfOp returns the module an operation belongs to ("" = core).
func moduleOfOp(op string) string {
	for _, m := range moduleDefs {
		for _, p := range m.OpPrefixes {
			if op == p || (strings.HasSuffix(p, ".") && strings.HasPrefix(op, p)) {
				return m.ID
			}
		}
	}
	return ""
}

func pathMatches(path, prefix string) bool {
	if i := strings.Index(prefix, "{id}"); i >= 0 {
		// /api/nodes/{id}/download
		head, tail := prefix[:i], prefix[i+4:]
		if !strings.HasPrefix(path, head) {
			return false
		}
		rest := path[len(head):]
		j := strings.IndexByte(rest, '/')
		return j > 0 && strings.HasPrefix(rest[j:], tail)
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(path, prefix)
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func moduleOfPath(path string) string {
	for _, m := range moduleDefs {
		for _, p := range m.Paths {
			if pathMatches(path, p) {
				return m.ID
			}
		}
	}
	return ""
}

// moduleGate answers 404 for routes of disabled modules.
func (s *Server) moduleGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := moduleOfPath(r.URL.Path); id != "" && !s.modOn(id) {
			writeErr(w, 404, "the "+id+" module is disabled")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type moduleView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Desc    string `json:"desc"`
	Enabled bool   `json:"enabled"`
}

func (s *Server) moduleViews() []moduleView {
	d := s.disabledModules()
	out := make([]moduleView, 0, len(moduleDefs))
	for _, m := range moduleDefs {
		out = append(out, moduleView{m.ID, m.Name, m.Desc, !d[m.ID]})
	}
	return out
}

func (s *Server) handleModules(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	writeJSON(w, 200, s.moduleViews())
}

// handleModulesSave changes which modules run (admin, password/2FA).
func (s *Server) handleModulesSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Disabled []string `json:"disabled"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	for _, id := range req.Disabled {
		if !knownModule(id) {
			writeErr(w, 400, "unknown module "+clip(id, 40))
			return
		}
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	if err := s.setDisabledModules(req.Disabled); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	sort.Strings(req.Disabled)
	s.audit(rc.user.Username, "modules.save", "", "success", "disabled: "+strings.Join(req.Disabled, ","), rc.ip)
	writeJSON(w, 200, s.moduleViews())
}
