package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/notify"
	"github.com/raynodes/raynodes/controller/store"
)

const notifyPurpose = "notify-channels"

var (
	notifyMu sync.Mutex
	rlMu     sync.Mutex
	rlLast   time.Time
)

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func (s *Server) channels() ([]notify.Channel, error) {
	sealed := s.Store.Setting("notify_channels", "")
	if sealed == "" {
		return nil, nil
	}
	plain, err := s.unseal(sealed, notifyPurpose)
	if err != nil {
		return nil, errors.New("notification settings cannot be decrypted")
	}
	var cs []notify.Channel
	return cs, json.Unmarshal([]byte(plain), &cs)
}

func (s *Server) saveChannels(cs []notify.Channel) error {
	b, _ := json.Marshal(cs)
	sealed, err := s.seal(string(b), notifyPurpose)
	if err != nil {
		return err
	}
	return s.Store.SetSetting("notify_channels", sealed)
}

// emit delivers an event to every enabled channel that wants it, plus the
// legacy single webhook. Failures are logged without URLs or tokens.
func (s *Server) emit(e notify.Event) {
	if e.At.IsZero() {
		e.At = s.now()
	}
	if e.Severity == "" {
		e.Severity = "info"
	}
	if s.emitHook != nil {
		s.emitHook(e)
	}
	cs, err := s.channels()
	if err != nil {
		s.log.Warn("notifications unavailable", "err", err)
	}
	if hook := s.Store.Setting("webhook_url", ""); hook != "" {
		cs = append(cs, notify.Channel{ID: "legacy", Name: "Webhook", Type: "webhook", URL: hook, Enabled: true})
	}
	for _, c := range cs {
		if !c.Enabled || !c.Wants(e.Kind) {
			continue
		}
		go func(c notify.Channel) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := notify.Send(ctx, c, e); err != nil {
				s.log.Warn("notification failed", "channel", c.Name, "type", c.Type, "err", err)
			}
		}(c)
	}
}

// eventFromAudit turns selected audit records into notifications.
func (s *Server) eventFromAudit(actor, action, target, outcome, detail string) {
	host := func(id string) string {
		if n, err := s.Store.GetNode(id); err == nil && n != nil {
			return n.Hostname
		}
		return id
	}
	switch {
	case outcome == "success" && (action == "pairing.approve" || action == "enrol_token.use"):
		h := host(target)
		s.emit(notify.Event{Kind: "node.enrolled", Title: "Device added: " + h, Message: h + " was added by " + actor + ".", NodeID: target, Hostname: h})
	case outcome == "success" && action == "node.revoke":
		s.emit(notify.Event{Kind: "node.revoked", Title: "Device removed: " + target, Message: "Device " + target + " was revoked by " + actor + ". " + detail, NodeID: target, Severity: "warning"})
	case action == "auth.login" && outcome == "rate_limited":
		// At most one notice per hour, whatever usernames an attacker tries.
		rlMu.Lock()
		quiet := s.now().Sub(rlLast) < time.Hour
		if !quiet {
			rlLast = s.now()
		}
		rlMu.Unlock()
		if !quiet {
			s.emit(notify.Event{Kind: "security", Title: "Sign-in attempts are being rate limited",
				Message: "Repeated failed sign-ins (latest for user " + strings.ToValidUTF8(clip(actor, 40), "?") + "). Check the audit log.", Severity: "warning"})
		}
	case outcome == "success" && (action == "mfa.totp_disable" || action == "mfa.passkey_remove" || action == "user.create" || action == "user.delete" || action == "cloudflare.publish"):
		s.emit(notify.Event{Kind: "security", Title: "Security change: " + action, Message: actor + ": " + action + " " + target, Severity: "info"})
	}
}

func (s *Server) handleNotifyList(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	cs, err := s.channels()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := []map[string]any{}
	for _, c := range cs {
		out = append(out, c.Redacted())
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleNotifySave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Channel notify.Channel `json:"channel"`
		Delete  bool           `json:"delete"`
		confirm
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	notifyMu.Lock()
	defer notifyMu.Unlock()
	cs, err := s.channels()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	idx := -1
	for i := range cs {
		if cs[i].ID == req.Channel.ID {
			idx = i
		}
	}
	c := req.Channel
	if req.Delete {
		if idx < 0 {
			writeErr(w, 404, "not found")
			return
		}
		cs = append(cs[:idx], cs[idx+1:]...)
	} else {
		if idx >= 0 { // blank secret fields keep their stored values
			old := cs[idx]
			if c.Token == "" {
				c.Token = old.Token
			}
			if c.SMTPPass == "" {
				c.SMTPPass = old.SMTPPass
			}
			if c.URL == "" && old.Type == c.Type {
				c.URL = old.URL
			}
		}
		if err := c.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if idx >= 0 {
			cs[idx] = c
		} else {
			if len(cs) >= 20 {
				writeErr(w, 400, "at most 20 channels")
				return
			}
			cs = append(cs, c)
		}
	}
	if err := s.saveChannels(cs); err != nil {
		writeErr(w, 500, "could not save")
		return
	}
	act := "notify.save"
	if req.Delete {
		act = "notify.delete"
	}
	s.audit(rc.user.Username, act, c.ID, "success", "type="+c.Type+" name="+c.Name, rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleNotifyTest(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	cs, err := s.channels()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, c := range cs {
		if c.ID == req.ID {
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			err := notify.Send(ctx, c, notify.Event{Kind: "test", Title: "Test notification", Message: "This channel works. Sent by " + rc.user.Username + ".", At: s.now()})
			if err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			writeJSON(w, 200, map[string]bool{"ok": true})
			return
		}
	}
	writeErr(w, 404, "not found")
}

func alertSeverity(r store.AlertRule) string {
	if r.Kind == "offline" {
		return "critical"
	}
	return "warning"
}
