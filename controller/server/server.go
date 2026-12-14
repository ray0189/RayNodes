// Package server implements the RayNodes controller: the node-facing
// enrolment/connect endpoints and the dashboard API.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"github.com/raynodes/raynodes/controller/notify"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"crypto/tls"

	"github.com/raynodes/raynodes/controller/auth"
	"github.com/raynodes/raynodes/controller/pairing"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/transport"
	"github.com/raynodes/raynodes/security/pki"
)

var Version = "dev"

// Set at release build time (ldflags). Install commands are only offered by
// signed release builds, so every command pins a verifiable release.
var (
	ReleaseRepo   = ""
	ReleasePubKey = ""
)

type Config struct {
	DataDir string
	// LegacyMetricsOnly refuses the metrics2 stream (tests: emulate an old controller).
	LegacyMetricsOnly bool
	// JobRetryBase is the first retry delay of failed jobs (default 15 s;
	// doubles with each attempt).
	JobRetryBase time.Duration
	// OSVURL overrides https://api.osv.dev (tests, mirrors).
	OSVURL string
	// AIBaseURL overrides the Claude API address (tests).
	AIBaseURL        string
	PublicOrigin     string // e.g. https://management.example.com (required for state-changing requests)
	AgentURL         string // public URL agents dial, e.g. https://nodes.example.com (optional; else settings)
	MetricsRetention time.Duration
	Argon            auth.Params
	SecureCookies    bool
	TrustedProxies   []netip.Prefix
	WebFS            fs.FS
	Now              func() time.Time
	Logger           *slog.Logger
}

type Server struct {
	emitHook   func(notify.Event) // tests only
	pushEvents chan pushEvent
	flow       *alertFlow
	prom       promCache
	sec        secState
	modules    moduleState
	jobs       jobEngine
	bsched     backupSched
	avsched    avSched
	storage    storageState
	updsched   updSched
	corr       *correlator
	series     *seriesCache
	// alertGroupWait batches notifications arriving close together; 0 sends at once.
	alertGroupWait time.Duration
	cfg            Config
	now            func() time.Time
	log            *slog.Logger
	Store          *store.Store
	CA             *pki.CA
	certs          *pki.ServerCertSource
	pairing        *pairing.Manager
	hub            *hub
	agentTLS       *tls.Config
	enrolTLS       *tls.Config

	loginLim, reauthLim, lookupLim, pairFailGlobal, enrolLim, connectLim, fwdLim *auth.Limiter

	tickets     ticketStore
	waSess      waSessions
	mfaMu       sync.Mutex
	pendingTOTP map[int64]pendingTOTP
	fwdMu       sync.Mutex
	fwdErr      map[string]string
	sched       scheduler
	latestMu    sync.Mutex
	latest      string
}

func New(cfg Config) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MetricsRetention == 0 {
		cfg.MetricsRetention = 7 * 24 * time.Hour
	}
	if cfg.Argon.Memory == 0 {
		cfg.Argon = auth.DefaultParams
	}
	if cfg.TrustedProxies == nil {
		for _, p := range []string{"127.0.0.0/8", "::1/128", "172.16.0.0/12"} {
			cfg.TrustedProxies = append(cfg.TrustedProxies, netip.MustParsePrefix(p))
		}
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "raynodes.db"))
	if err != nil {
		return nil, err
	}
	ca, err := pki.LoadOrCreateCA(cfg.DataDir)
	if err != nil {
		st.Close()
		return nil, err
	}
	n := cfg.Now
	s := &Server{
		pushEvents: make(chan pushEvent, 256),
		flow:       newAlertFlow(), corr: newCorrelator(), series: newSeriesCache(),
		alertGroupWait: defaultGroupWait,
		cfg:            cfg, now: n, log: cfg.Logger, Store: st, CA: ca,
		certs:          pki.NewServerCertSource(ca),
		pairing:        pairing.NewManager(n),
		hub:            newHub(),
		loginLim:       auth.NewLimiter(5, 15*time.Minute, 15*time.Minute, n),
		reauthLim:      auth.NewLimiter(5, 15*time.Minute, 15*time.Minute, n),
		lookupLim:      auth.NewLimiter(10, time.Minute, 10*time.Minute, n),
		pairFailGlobal: auth.NewLimiter(30, 10*time.Minute, 15*time.Minute, n),
		enrolLim:       auth.NewLimiter(10, time.Minute, 5*time.Minute, n),
		connectLim:     auth.NewLimiter(60, time.Minute, time.Minute, n),
		fwdLim:         auth.NewLimiter(600, time.Minute, time.Minute, n),
		pendingTOTP:    map[int64]pendingTOTP{},
		fwdErr:         map[string]string{},
	}
	s.agentTLS = transport.ServerConfig(s.certs, ca.Cert, true, s.verifyNodeCert)
	s.enrolTLS = transport.ServerConfig(s.certs, ca.Cert, false, nil)
	return s, nil
}

// Start launches all background workers (maintenance, alerts, collectors,
// scheduled tasks) until ctx is cancelled.
func (s *Server) Start(ctx context.Context) {
	go s.RunMaintenance(ctx)
	go s.RunAlerts(ctx, 30*time.Second)
	go s.RunUptime(ctx)
	go s.runPushEvents(ctx)
	go s.RunRollups(ctx, time.Minute)
	go s.RunLogRetention(ctx, 10*time.Minute)
	go s.RunCollectors(ctx)
	go s.RunSecurity(ctx)
	go s.RunJobs(ctx)
	go s.RunVulns(ctx)
	go s.RunStorage(ctx)
	s.reloadTasks()
	s.reloadBackupSchedule()
	s.reloadAVSchedule()
	s.reloadUpdateSchedule()
	go func() { <-ctx.Done(); s.stopTasks() }()
}

func (s *Server) Close() error {
	s.stopTasks()
	s.hub.closeAll()
	return s.Store.Close()
}

// RunMaintenance prunes bounded storage until ctx is cancelled.
func (s *Server) RunMaintenance(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		now := s.now()
		_ = s.Store.PruneMetrics(now.Add(-s.retention()))
		_ = s.Store.PruneSessions(now)
		_ = s.Store.PurgeEnrolTokens(now)
		_ = s.Store.PurgeMonitorResults(now.Add(-7 * 24 * time.Hour)) // daily rollups keep 400 days
		_ = s.Store.PurgeMaintenance(now.Add(-30 * 24 * time.Hour))
		_ = s.Store.PurgeIncidents(now.Add(-400 * 24 * time.Hour))
		_ = s.Store.PurgeSecurityEvents(now.Add(-90 * 24 * time.Hour))
		_ = s.Store.PurgeJobs(now.Add(-jobRetention))
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.EnrolPath, s.handleEnrol)
	mux.HandleFunc("GET "+protocol.ConnectPath, s.handleConnect)

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.authed("viewer", s.handleLogout))
	mux.HandleFunc("GET /api/me", s.authed("viewer", s.handleMe))
	mux.HandleFunc("GET /api/controller", s.authed("viewer", s.handleControllerInfo))
	mux.HandleFunc("GET /api/overview", s.authed("viewer", s.handleOverview))
	mux.HandleFunc("GET /api/nodes", s.authed("viewer", s.handleNodes))
	mux.HandleFunc("GET /api/nodes/{id}/metrics", s.authed("viewer", s.handleNodeMetrics))
	mux.HandleFunc("POST /api/nodes/{id}/revoke", s.authed("admin", s.handleRevoke))
	mux.HandleFunc("GET /api/nodes/{id}/series", s.authed("viewer", s.handleSeries))
	mux.HandleFunc("GET /api/nodes/{id}/series/keys", s.authed("viewer", s.handleSeriesKeys))
	mux.HandleFunc("GET /api/nodes/{id}/live", s.authed("viewer", s.handleLive))
	mux.HandleFunc("GET /api/logs", s.authed("viewer", s.handleLogSearch))
	mux.HandleFunc("GET /api/logs/units", s.authed("viewer", s.handleLogUnits))
	mux.HandleFunc("GET /api/monitors", s.authed("viewer", s.handleMonitors))
	mux.HandleFunc("POST /api/monitors", s.authed("admin", s.handleMonitorSave))
	mux.HandleFunc("POST /api/monitors/test", s.authed("admin", s.handleMonitorTest))
	mux.HandleFunc("GET /api/push/{token}", s.handlePush)
	mux.HandleFunc("POST /api/push/{token}", s.handlePush)
	mux.HandleFunc("GET /api/status-pages", s.authed("viewer", s.handleStatusPages))
	mux.HandleFunc("POST /api/status-pages", s.authed("admin", s.handleStatusPageSave))
	mux.HandleFunc("GET /api/public/status/{slug}", s.handlePublicStatus)
	mux.HandleFunc("POST /api/nodes/update-agents", s.authed("admin", s.handleUpdateAgents))
	mux.HandleFunc("GET /api/notify/channels", s.authed("admin", s.handleNotifyList))
	mux.HandleFunc("POST /api/notify/channels", s.authed("admin", s.handleNotifySave))
	mux.HandleFunc("POST /api/notify/test", s.authed("admin", s.handleNotifyTest))
	mux.HandleFunc("GET /api/cloudflare", s.authed("admin", s.handleCFStatus))
	mux.HandleFunc("POST /api/cloudflare/token", s.authed("admin", s.handleCFToken))
	mux.HandleFunc("GET /api/cloudflare/tunnels", s.authed("admin", s.handleCFTunnels))
	mux.HandleFunc("POST /api/cloudflare/plan", s.authed("admin", s.handleCFPlan))
	mux.HandleFunc("POST /api/cloudflare/apply", s.authed("admin", s.handleCFApply))
	mux.HandleFunc("POST /api/cloudflare/remove", s.authed("admin", s.handleCFRemove))
	mux.HandleFunc("POST /api/cloudflare/create-tunnel", s.authed("admin", s.handleCFCreateTunnel))
	mux.HandleFunc("GET /api/cloudflare/check", s.authed("admin", s.handleCFCheck))
	mux.HandleFunc("POST /api/enrol-tokens", s.authed("admin", s.handleEnrolTokenCreate))
	mux.HandleFunc("GET /api/enrol-tokens/{id}", s.authed("admin", s.handleEnrolTokenStatus))
	mux.HandleFunc("POST /api/pairing/lookup", s.authed("admin", s.handlePairLookup))
	mux.HandleFunc("POST /api/pairing/approve", s.authed("admin", s.handlePairApprove))
	mux.HandleFunc("POST /api/pairing/deny", s.authed("admin", s.handlePairDeny))
	mux.HandleFunc("GET /api/audit", s.authed("admin", s.handleAudit))

	mux.HandleFunc("POST /api/nodes/{id}/op", s.authed("viewer", s.handleOp))
	mux.HandleFunc("GET /api/nodes/{id}/download", s.authed("viewer", s.handleDownload))
	mux.HandleFunc("POST /api/nodes/{id}/upload", s.authed("viewer", s.handleUpload))
	mux.HandleFunc("POST /api/ws-ticket", s.authed("viewer", s.handleWSTicket))
	mux.HandleFunc("GET /api/ws", s.authed("viewer", s.handleWS))
	mux.HandleFunc("POST /api/bulk", s.authed("operator", s.handleBulk))

	mux.HandleFunc("POST /api/login/passkey/begin", s.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /api/login/passkey/finish", s.handlePasskeyLoginFinish)
	mux.HandleFunc("POST /api/me/password", s.authed("viewer", s.handleChangePassword))
	mux.HandleFunc("GET /api/me/sessions", s.authed("viewer", s.handleSessions))
	mux.HandleFunc("POST /api/me/sessions/revoke-others", s.authed("viewer", s.handleRevokeOtherSessions))
	mux.HandleFunc("POST /api/me/totp/setup", s.authed("viewer", s.handleTOTPSetup))
	mux.HandleFunc("POST /api/me/totp/enable", s.authed("viewer", s.handleTOTPEnable))
	mux.HandleFunc("POST /api/me/totp/disable", s.authed("viewer", s.handleTOTPDisable))
	mux.HandleFunc("POST /api/me/recovery/regenerate", s.authed("viewer", s.handleRecoveryRegenerate))
	mux.HandleFunc("GET /api/me/passkeys", s.authed("viewer", s.handlePasskeys))
	mux.HandleFunc("POST /api/me/passkeys/begin", s.authed("viewer", s.handlePasskeyRegisterBegin))
	mux.HandleFunc("POST /api/me/passkeys/finish", s.authed("viewer", s.handlePasskeyRegisterFinish))
	mux.HandleFunc("POST /api/me/passkeys/delete", s.authed("viewer", s.handlePasskeyDelete))

	mux.HandleFunc("GET /api/users", s.authed("admin", s.handleUsers))
	mux.HandleFunc("POST /api/users", s.authed("admin", s.handleCreateUser))
	mux.HandleFunc("POST /api/users/{uid}", s.authed("admin", s.handleUpdateUser))

	mux.HandleFunc("GET /api/forwards", s.authed("admin", s.handleForwards))
	mux.HandleFunc("POST /api/forwards", s.authed("admin", s.handleCreateForward))
	mux.HandleFunc("POST /api/forwards/{fid}", s.authed("admin", s.handleUpdateForward))

	mux.HandleFunc("GET /api/alerts", s.authed("viewer", s.handleAlerts))
	mux.HandleFunc("GET /api/alert-rules", s.authed("viewer", s.handleAlertRules))
	mux.HandleFunc("POST /api/alert-rules", s.authed("admin", s.handleSaveAlertRule))
	mux.HandleFunc("POST /api/alerts/{id}/ack", s.authed("operator", s.handleAlertAck))
	mux.HandleFunc("GET /api/metrics/prometheus", s.handlePrometheus)
	mux.HandleFunc("GET /api/metrics-export", s.authed("admin", s.handleScrapeStatus))
	mux.HandleFunc("POST /api/metrics-export", s.authed("admin", s.handleScrapeToken))
	mux.HandleFunc("GET /api/security/events", s.authed("viewer", s.handleSecurityEvents))
	mux.HandleFunc("GET /api/dashboards", s.authed("viewer", s.handleDashboards))
	mux.HandleFunc("POST /api/dashboards", s.authed("viewer", s.handleDashboardSave))
	mux.HandleFunc("GET /api/servicemap", s.authed("viewer", s.handleServiceMap))
	mux.HandleFunc("GET /api/ai/config", s.authed("admin", s.handleAIConfig))
	mux.HandleFunc("POST /api/ai/config", s.authed("admin", s.handleAIConfig))
	mux.HandleFunc("POST /api/incidents/{id}/diagnose", s.authed("operator", s.handleDiagnose))
	mux.HandleFunc("GET /api/incidents", s.authed("viewer", s.handleIncidents))
	mux.HandleFunc("GET /api/forecasts", s.authed("viewer", s.handleForecasts))
	mux.HandleFunc("GET /api/maintenance", s.authed("viewer", s.handleMaintenance))
	mux.HandleFunc("POST /api/maintenance", s.authed("admin", s.handleMaintenanceSave))

	mux.HandleFunc("GET /api/tasks", s.authed("admin", s.handleTasks))
	mux.HandleFunc("POST /api/tasks", s.authed("admin", s.handleSaveTask))
	mux.HandleFunc("GET /api/tasks/{tid}/runs", s.authed("admin", s.handleTaskRuns))

	mux.HandleFunc("GET /api/settings", s.authed("admin", s.handleSettings))
	mux.HandleFunc("POST /api/settings", s.authed("admin", s.handleSaveSettings))
	mux.HandleFunc("POST /api/settings/test-webhook", s.authed("admin", s.handleTestWebhook))
	mux.HandleFunc("GET /api/backups", s.authed("viewer", s.handleBackupPlans))
	mux.HandleFunc("POST /api/backups", s.authed("admin", s.handleBackupPlanSave))
	mux.HandleFunc("POST /api/backups/{pid}/run", s.authed("operator", s.handleBackupRun))
	mux.HandleFunc("GET /api/backups/{pid}/snapshots", s.authed("viewer", s.handleBackupSnapshots))
	mux.HandleFunc("GET /api/backups/{pid}/ls", s.authed("viewer", s.handleBackupLs))
	mux.HandleFunc("POST /api/backups/{pid}/restore", s.authed("admin", s.handleBackupRestore))
	mux.HandleFunc("POST /api/files/copy", s.authed("operator", s.handleCopy))
	mux.HandleFunc("GET /api/files/upload", s.authed("viewer", s.handleUploadStatus))
	mux.HandleFunc("PUT /api/files/upload", s.authed("viewer", s.handleUploadChunk))
	mux.HandleFunc("POST /api/files/upload", s.authed("viewer", s.handleUploadCommit))
	mux.HandleFunc("GET /api/vulns", s.authed("viewer", s.handleVulns))
	mux.HandleFunc("POST /api/vulns/scan", s.authed("operator", s.handleVulnScan))
	mux.HandleFunc("GET /api/av", s.authed("viewer", s.handleAV))
	mux.HandleFunc("POST /api/av/policies", s.authed("admin", s.handleAVPolicy))
	mux.HandleFunc("POST /api/av/scan", s.authed("operator", s.handleAVScan))
	mux.HandleFunc("GET /api/av/quarantine", s.authed("viewer", s.handleAVQuarantineList))
	mux.HandleFunc("POST /api/av/action", s.authed("admin", s.handleAVAction))
	mux.HandleFunc("GET /api/storage", s.authed("viewer", s.handleStorage))
	mux.HandleFunc("GET /api/update-schedules", s.authed("viewer", s.handleUpdateSchedules))
	mux.HandleFunc("POST /api/update-schedules", s.authed("admin", s.handleUpdateSave))
	mux.HandleFunc("POST /api/update-schedules/run", s.authed("admin", s.handleUpdateRun))
	mux.HandleFunc("GET /api/apps/catalog", s.authed("viewer", s.handleCatalog))
	mux.HandleFunc("POST /api/apps/deploy", s.authed("admin", s.handleAppDeploy))
	mux.HandleFunc("GET /api/reports/fleet", s.authed("viewer", s.handleFleetReport))
	mux.HandleFunc("GET /api/vms", s.authed("viewer", s.handleVMs))
	mux.HandleFunc("GET /api/wireguard", s.authed("viewer", s.handleWireGuard))
	mux.HandleFunc("GET /api/jobs", s.authed("viewer", s.handleJobs))
	mux.HandleFunc("POST /api/jobs", s.authed("operator", s.handleJobStart))
	mux.HandleFunc("POST /api/jobs/{jid}/cancel", s.authed("viewer", s.handleJobCancel))
	mux.HandleFunc("GET /api/modules", s.authed("viewer", s.handleModules))
	mux.HandleFunc("POST /api/modules", s.authed("admin", s.handleModulesSave))
	mux.HandleFunc("GET /api/updates", s.authed("viewer", s.handleUpdates))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, 404, "not found") })
	if s.cfg.WebFS != nil {
		mux.Handle("/", spaHandler(s.cfg.WebFS))
	}
	return s.securityHeaders(s.moduleGate(mux))
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=()")
		if s.cfg.SecureCookies {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func spaHandler(fsys fs.FS) http.Handler {
	files := http.FileServer(http.FS(fsys))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if f, err := fsys.Open(p); err == nil {
				f.Close()
				files.ServeHTTP(w, r)
				return
			}
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		files.ServeHTTP(w, r2)
	})
}

// clientIP honours CF-Connecting-IP only from trusted proxy addresses
// (cloudflared on the same host / Docker bridge).
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err == nil {
		for _, p := range s.cfg.TrustedProxies {
			if p.Contains(addr.Unmap()) {
				if cf := r.Header.Get("CF-Connecting-IP"); cf != "" {
					if a, err := netip.ParseAddr(cf); err == nil {
						return a.String()
					}
				}
				break
			}
		}
	}
	return host
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func sha(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func (s *Server) audit(actor, action, target, outcome, detail, ip string) {
	if err := s.Store.Audit(store.AuditEntry{TS: s.now(), Actor: actor, Action: action, Target: target, Outcome: outcome, Detail: detail, IP: ip}); err != nil {
		s.log.Error("audit write failed", "err", err)
	}
	s.eventFromAudit(actor, action, target, outcome, detail)
}
