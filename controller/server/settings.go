package server

import (
	"context"
	"encoding/json"
	"github.com/raynodes/raynodes/controller/notify"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/protocol"
)

var repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func (s *Server) retention() time.Duration {
	if d, err := strconv.Atoi(s.Store.Setting("metrics_retention_days", "")); err == nil && d >= 1 && d <= 365 {
		return time.Duration(d) * 24 * time.Hour
	}
	return s.cfg.MetricsRetention
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	writeJSON(w, 200, map[string]any{
		"metrics_retention_days": int(s.retention().Hours() / 24),
		"webhook_url":            s.Store.Setting("webhook_url", ""),
		"update_repo":            s.Store.Setting("update_repo", ""),
	})
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		confirm
		Retention  int    `json:"metrics_retention_days"`
		WebhookURL string `json:"webhook_url"`
		UpdateRepo string `json:"update_repo"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Retention < 1 || req.Retention > 365 || !validWebhook(req.WebhookURL) || (req.UpdateRepo != "" && !repoRE.MatchString(req.UpdateRepo)) {
		writeErr(w, 400, "retention 1-365 days, webhook must be https://, repo owner/name")
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	s.Store.SetSetting("metrics_retention_days", strconv.Itoa(req.Retention))
	s.Store.SetSetting("webhook_url", req.WebhookURL)
	s.Store.SetSetting("update_repo", req.UpdateRepo)
	s.audit(rc.user.Username, "settings.update", "", "success", "retention="+strconv.Itoa(req.Retention)+" repo="+req.UpdateRepo+" webhook_set="+strconv.FormatBool(req.WebhookURL != ""), rc.ip)
	go s.checkUpdates()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	n := s.now()
	nd := &struct{}{}
	_ = nd
	s.notifyRaw("test", "RayNodes webhook test at "+n.UTC().Format(time.RFC3339))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) notifyRaw(event, msg string) {
	s.emit(notify.Event{Kind: event, Title: msg, Message: msg})
}

// checkUpdates reads the latest GitHub release tag (informational only;
// installation always verifies signatures).
func (s *Server) checkUpdates() {
	repo := s.Store.Setting("update_repo", "")
	if repo == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var rel struct {
		Tag string `json:"tag_name"`
	}
	if resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel) == nil {
		s.latestMu.Lock()
		changed := s.latest != rel.Tag
		s.latest = rel.Tag
		s.latestMu.Unlock()
		if changed && rel.Tag != "" && rel.Tag != Version && rel.Tag != "v"+Version && s.Store.Setting("notified_release", "") != rel.Tag {
			_ = s.Store.SetSetting("notified_release", rel.Tag)
			s.emit(notify.Event{Kind: "update.available", Title: "RayNodes " + clip(rel.Tag, 30) + " is available",
				Message: "A new signed release is available. Update with install.sh (option 3)."})
		}
	}
}

func (s *Server) handleUpdates(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	s.latestMu.Lock()
	latest := s.latest
	s.latestMu.Unlock()
	writeJSON(w, 200, map[string]string{"controller_version": Version, "latest": latest, "repo": s.Store.Setting("update_repo", "")})
}

// RunCollectors refreshes slow-changing per-node data (Docker summary,
// pending package updates) for the overview.
func (s *Server) RunCollectors(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	tick := 0
	for {
		nodes, _ := s.Store.ListNodes()
		for _, n := range nodes {
			ac := s.hub.get(n.ID)
			if ac == nil {
				continue
			}
			ac.mu.Lock()
			caps := []string{}
			if ac.hello != nil {
				caps = ac.hello.Capabilities
			}
			needUpd := ac.updatesAt.IsZero() || time.Since(ac.updatesAt) > 6*time.Hour
			ac.mu.Unlock()
			if hasCap(caps, protocol.CapDocker) {
				s.collectDocker(ctx, ac)
			}
			if needUpd {
				s.collectUpdates(ctx, ac)
			}
		}
		if tick%720 == 0 {
			go s.checkUpdates()
		}
		tick++
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func hasCap(caps []string, c string) bool {
	for _, x := range caps {
		if x == c {
			return true
		}
	}
	return false
}

func (s *Server) collectDocker(ctx context.Context, ac *agentConn) {
	_, res, err := s.nodeOp(ctx, ac.nodeID, "controller", "docker.ps", nil, 30*time.Second)
	if err != nil {
		return
	}
	var cs []struct{ State, Health string }
	json.Unmarshal(res, &cs)
	d := &dockerSummary{Total: len(cs)}
	for _, c := range cs {
		if c.State == "running" {
			d.Running++
		}
		if strings.Contains(c.Health, "unhealthy") {
			d.Unhealthy++
		}
	}
	ac.mu.Lock()
	ac.docker = d
	ac.mu.Unlock()
}

func (s *Server) collectUpdates(ctx context.Context, ac *agentConn) {
	_, res, err := s.nodeOp(ctx, ac.nodeID, "controller", "pkg.updates", nil, 2*time.Minute)
	ac.mu.Lock()
	ac.updatesAt = time.Now()
	ac.mu.Unlock()
	if err != nil {
		return
	}
	var ps []struct{ Security bool }
	json.Unmarshal(res, &ps)
	u := &updateSummary{Total: len(ps)}
	for _, p := range ps {
		if p.Security {
			u.Security++
		}
	}
	ac.mu.Lock()
	ac.updates = u
	ac.mu.Unlock()
}
