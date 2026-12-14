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
	// OptIn modules start disabled (they send data to outside services or
	// add load); an administrator turns them on.
	OptIn bool
}

var moduleDefs = []moduleDef{
	{"docker", "Docker and Compose", "Containers, images, volumes, networks and stacks.", nil, []string{"docker."}, false},
	{"files", "File manager", "Browse, edit, upload and download files within node-policy roots.", []string{"/api/nodes/{id}/download", "/api/nodes/{id}/upload", "/api/files/"}, []string{"files."}, false},
	{"terminal", "Terminal and commands", "Interactive shells and one-off commands.", nil, []string{"terminal", "exec.run"}, false},
	{"packages", "Package updates", "List and apply operating-system updates, scheduled rollouts.", []string{"/api/update-schedules"}, []string{"pkg."}, false},
	{"services", "Services and logs on demand", "systemd services and journal viewing.", nil, []string{"svc.", "logs.journal", "logs.follow"}, false},
	{"logs", "Central logs", "Collect, search and retain device logs.", []string{"/api/logs"}, nil, false},
	{"uptime", "Uptime and integrations", "Synthetic checks, heartbeats, status pages, app integrations.", []string{"/api/monitors", "/api/push/", "/api/status-pages", "/api/public/status/"}, []string{"net.probe"}, false},
	{"automation", "Automation", "Scheduled commands.", []string{"/api/tasks"}, nil, false},
	{"forwarding", "Port forwarding", "Authorised, destination-restricted forwards.", []string{"/api/forwards"}, []string{"fwd."}, false},
	{"cloudflare", "Cloudflare publishing", "Tunnels and DNS.", []string{"/api/cloudflare"}, nil, false},
	{"security", "Security monitoring", "File integrity and SSH login monitoring.", []string{"/api/security/"}, []string{"sec."}, false},
	{"servicemap", "Service map", "Connections between processes and devices.", []string{"/api/servicemap"}, []string{"sys.connections"}, false},
	{"dashboards", "Custom dashboards", "Saved chart layouts.", []string{"/api/dashboards"}, nil, false},
	{"backups", "Backups", "Encrypted, deduplicated restic backups, verification and restores.", []string{"/api/backups"}, []string{"backup."}, false},
	{"prometheus", "Prometheus export", "Token-protected metrics endpoint.", []string{"/api/metrics/prometheus", "/api/metrics-export"}, nil, false},
	{"apps", "App catalogue", "Deploy curated, version-pinned apps as Compose projects.", []string{"/api/apps/"}, []string{"app."}, false},
	{"ai", "AI diagnostics", "Summarise an incident with Claude, citing evidence. Read-only; sends redacted incident data to the Claude API.", []string{"/api/ai/"}, nil, true},
	{"virt", "Virtual machines", "Read-only view of libvirt virtual machines on your devices.", []string{"/api/vms"}, []string{"vm."}, false},
	{"wireguard", "WireGuard", "Read-only view of WireGuard interfaces, peers and handshakes across devices.", []string{"/api/wireguard"}, []string{"wg."}, false},
	{"storage", "Storage health", "RAID, ZFS and LVM status with alerts when something degrades.", []string{"/api/storage"}, []string{"storage."}, false},
	{"vulns", "Vulnerability matching", "Matches installed packages against the OSV.dev database. Sends package names and versions (never hostnames or file contents) to api.osv.dev.", []string{"/api/vulns"}, []string{"pkg.inventory"}, true},
	{"antivirus", "Antivirus (ClamAV)", "Scheduled and on-demand ClamAV scans on devices that allow them, with quarantine of detected files.", []string{"/api/av"}, []string{"av."}, true},
}

const (
	settingModules = "modules_disabled"
	settingOptIn   = "modules_enabled" // opt-in modules that were turned on
)

type moduleState struct {
	mu       sync.Mutex
	disabled map[string]bool
	loaded   time.Time
}

func knownModule(id string) bool { return moduleByID(id) != nil }

func moduleByID(id string) *moduleDef {
	for i := range moduleDefs {
		if moduleDefs[i].ID == id {
			return &moduleDefs[i]
		}
	}
	return nil
}

func (s *Server) disabledModules() map[string]bool {
	ms := &s.modules
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.disabled == nil || time.Since(ms.loaded) > 10*time.Second {
		d := map[string]bool{}
		for _, id := range strings.Split(s.Store.Setting(settingModules, ""), ",") {
			if m := moduleByID(strings.TrimSpace(id)); m != nil && !m.OptIn {
				d[m.ID] = true
			}
		}
		on := map[string]bool{}
		for _, id := range strings.Split(s.Store.Setting(settingOptIn, ""), ",") {
			on[strings.TrimSpace(id)] = true
		}
		for _, m := range moduleDefs {
			if m.OptIn && !on[m.ID] {
				d[m.ID] = true
			}
		}
		ms.disabled, ms.loaded = d, time.Now()
	}
	return ms.disabled
}

func (s *Server) modOn(id string) bool { return !s.disabledModules()[id] }

func (s *Server) setDisabledModules(ids []string) error {
	off := map[string]bool{}
	for _, id := range ids {
		off[id] = true
	}
	clean, optIn := []string{}, []string{}
	for _, m := range moduleDefs {
		switch {
		case m.OptIn && !off[m.ID]:
			optIn = append(optIn, m.ID)
		case !m.OptIn && off[m.ID]:
			clean = append(clean, m.ID)
		}
	}
	if err := s.Store.SetSetting(settingModules, strings.Join(clean, ",")); err != nil {
		return err
	}
	if err := s.Store.SetSetting(settingOptIn, strings.Join(optIn, ",")); err != nil {
		return err
	}
	s.modules.mu.Lock()
	s.modules.disabled = nil
	s.modules.mu.Unlock()
	return nil
}

// moduleOfOp returns the module an operation belongs to ("" = core).
func moduleOfOp(op string) string {
	for _, m := range moduleDefs { // an exact name wins over a prefix
		for _, p := range m.OpPrefixes {
			if op == p {
				return m.ID
			}
		}
	}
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
