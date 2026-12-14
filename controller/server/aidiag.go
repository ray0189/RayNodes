package server

// AI diagnostics (module "ai", opt-in, read-only). An operator asks for a
// summary of one incident. The controller gathers numbered, redacted
// evidence it already holds (the incident's events and hypotheses, and the
// storage and vulnerability state of the devices involved), sends it to the
// Claude API with the administrator's key, and shows only claims that cite
// that evidence. The model is given no tools: it cannot reach devices, and
// its proposed actions are text that a person may choose to act on.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/raynodes/raynodes/controller/aidiag"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
)

const (
	aiKeyPurpose   = "ai-api-key"
	aiDefaultModel = "claude-opus-5-5"
)

var aiModels = map[string]bool{"claude-opus-5-5": true, "claude-sonnet-5-5": true, "claude-haiku-5-5": true}

func (s *Server) handleAIConfig(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"configured": s.Store.Setting("ai_key", "") != "", "model": s.Store.Setting("ai_model", aiDefaultModel), "models": []string{"claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"}})
		return
	}
	var req struct {
		APIKey string `json:"api_key"`
		Model  string `json:"model"`
		Clear  bool   `json:"clear"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Model != "" && !aiModels[req.Model] {
		writeErr(w, 400, "unsupported model")
		return
	}
	req.APIKey = strings.TrimSpace(req.APIKey)
	if req.APIKey != "" && (len(req.APIKey) > 512 || strings.ContainsAny(req.APIKey, " \r\n\t")) {
		writeErr(w, 400, "invalid API key")
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	if req.Clear {
		s.Store.SetSetting("ai_key", "")
	} else if req.APIKey != "" {
		sealed, err := s.seal(req.APIKey, aiKeyPurpose)
		if err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		s.Store.SetSetting("ai_key", sealed)
	}
	if req.Model != "" {
		s.Store.SetSetting("ai_model", req.Model)
	}
	s.audit(rc.user.Username, "ai.config", "", "success", fmt.Sprintf("model=%s key_changed=%v cleared=%v", req.Model, req.APIKey != "", req.Clear), rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// aiEvidence gathers what the controller already knows about an incident.
func (s *Server) aiEvidence(in store.Incident, d incidentData) []aidiag.Evidence {
	var b aidiag.Builder
	nodes := map[string]bool{}
	for _, e := range d.Events {
		hosts := []string{}
		for _, n := range e.Nodes {
			nodes[n] = true
			hosts = append(hosts, s.hostname(n))
		}
		t := fmt.Sprintf("%s [%s] %s", time.Unix(e.At, 0).UTC().Format(time.RFC3339), e.Severity, e.Title)
		if len(hosts) > 0 {
			t += " on " + strings.Join(hosts, ", ")
		}
		if e.Cause != "" {
			t += "; cause: " + e.Cause
		}
		if e.ResolvedAt != nil {
			t += "; resolved " + time.Unix(*e.ResolvedAt, 0).UTC().Format(time.RFC3339)
		}
		b.Add("event", t)
	}
	for _, h := range d.Hypotheses {
		b.Add("correlation", fmt.Sprintf("rule-based hypothesis (%s confidence): %s; reasons: %s", h.Confidence, h.Title, strings.Join(h.Reasons, "; ")))
	}
	s.storage.mu.Lock()
	for n := range nodes {
		if rep, ok := s.storage.last[n]; ok {
			for _, it := range rep.Items {
				if it.Health != "ok" {
					b.Add("storage", fmt.Sprintf("%s: %s %s is %s %s", s.hostname(n), it.Kind, it.Name, it.Health, it.Detail))
				}
			}
		}
	}
	s.storage.mu.Unlock()
	for n := range nodes {
		fs, _ := s.Store.VulnFindings(n)
		c := 0
		for _, f := range fs {
			if f.Severity == "critical" {
				c++
			}
		}
		if c > 0 {
			b.Add("vulnerabilities", fmt.Sprintf("%s has %d open critical vulnerabilities", s.hostname(n), c))
		}
		if nd, err := s.Store.GetNode(n); err == nil && nd != nil {
			on := "online"
			if s.hub.get(n) == nil {
				on = "offline"
			}
			b.Add("device", fmt.Sprintf("%s: %s, %s, agent %s, %s", nd.Hostname, nd.OS, nd.Arch, nd.AgentVersion, on))
		}
	}
	return b.Items()
}

func (s *Server) handleDiagnose(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if !s.modOn("ai") {
		writeErr(w, 404, "the ai module is disabled")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	sealed := s.Store.Setting("ai_key", "")
	if sealed == "" {
		writeErr(w, 409, "an administrator has not configured an API key")
		return
	}
	var in *store.Incident
	all, _ := s.Store.Incidents(false, 1000)
	for i := range all {
		if all[i].ID == id {
			in = &all[i]
		}
	}
	var d incidentData
	if in == nil || json.Unmarshal(in.Data, &d) != nil {
		writeErr(w, 404, "no such incident")
		return
	}
	for _, e := range d.Events {
		for _, n := range e.Nodes {
			if !s.can(rc.user, n, protocol.CapMonitor) {
				writeErr(w, 403, "insufficient permissions for a device in this incident")
				return
			}
		}
	}
	key, err := s.unseal(sealed, aiKeyPurpose)
	if err != nil {
		writeErr(w, 500, "the stored API key cannot be decrypted; set it again")
		return
	}
	ev := s.aiEvidence(*in, d)
	model := s.Store.Setting("ai_model", aiDefaultModel)
	// Only the administrator's key: never credentials or a base URL from the
	// controller's environment or the host's Anthropic profiles.
	opts := []option.RequestOption{option.WithoutEnvironmentDefaults(), option.WithAPIKey(key), option.WithMaxRetries(2)}
	if s.cfg.AIBaseURL != "" {
		opts = append(opts, option.WithBaseURL(s.cfg.AIBaseURL))
	}
	client := anthropic.NewClient(opts...)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	resp, err := client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:        anthropic.Model(model),
		MaxTokens:    16000,
		System:       []anthropic.TextBlockParam{{Text: aidiag.System}},
		OutputConfig: anthropic.OutputConfigParam{Format: anthropic.JSONOutputFormatParam{Schema: aidiag.Schema()}},
		Messages:     []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(aidiag.Prompt(in.Title, ev)))},
	})
	outcome := "success"
	defer func() {
		s.audit(rc.user.Username, "ai.diagnose", "", outcome, fmt.Sprintf("incident %d, %d evidence items sent to %s", id, len(ev), model), rc.ip)
	}()
	if err != nil {
		outcome = "failure"
		writeErr(w, 502, "the AI request failed: "+clip(aidiag.Redact(err.Error()), 300))
		return
	}
	if resp.StopReason == anthropic.StopReasonRefusal {
		outcome = "failure"
		writeErr(w, 502, "the model declined to answer")
		return
	}
	var text string
	for _, blk := range resp.Content {
		if t, ok := blk.AsAny().(anthropic.TextBlock); ok {
			text += t.Text
		}
	}
	res, err := aidiag.Check(text, ev)
	if err != nil {
		outcome = "failure"
		writeErr(w, 502, err.Error())
		return
	}
	res.Model = model
	writeJSON(w, 200, map[string]any{"result": res, "evidence": ev})
}
