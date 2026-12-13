package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/controller/pairing"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/security/pki"
)

const (
	sessionAbsolute = 12 * time.Hour
	sessionIdle     = time.Hour
	maxBody         = 64 << 10
)

var roleRank = map[string]int{"viewer": 1, "operator": 2, "admin": 3}

type reqCtx struct {
	user *store.User
	hash []byte
	ip   string
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, 400, "invalid request body")
		return false
	}
	return true
}

func (s *Server) cookieName() string {
	if s.cfg.SecureCookies {
		return "__Host-raynodes"
	}
	return "raynodes_session"
}

// originOK enforces strict same-origin for every state-changing request.
// Fails closed when no public origin is configured.
var loopbackHostRE = regexp.MustCompile(`^(localhost|127\.0\.0\.1):[0-9]{1,5}$`)

func (s *Server) originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if s.cfg.PublicOrigin != "" && o != "" && o == s.cfg.PublicOrigin {
		return true
	}
	// Direct loopback access (e.g. an SSH tunnel before Cloudflare is set up):
	// the page's origin must be exactly the loopback host it is talking to.
	// Requests arriving through Cloudflare carry the public Host and never match.
	return o != "" && loopbackHostRE.MatchString(r.Host) && o == "http://"+r.Host
}

func (s *Server) authed(minRole string, h func(http.ResponseWriter, *http.Request, *reqCtx)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(s.cookieName())
		if err != nil {
			writeErr(w, 401, "authentication required")
			return
		}
		tok, err := base64.RawURLEncoding.DecodeString(c.Value)
		if err != nil || len(tok) != 32 {
			writeErr(w, 401, "authentication required")
			return
		}
		hash := sha(tok)
		sess, err := s.Store.GetSession(hash)
		now := s.now()
		if err != nil || now.After(sess.ExpiresAt) || now.Sub(sess.LastSeen) > sessionIdle {
			if err == nil {
				_ = s.Store.DeleteSession(hash)
			}
			writeErr(w, 401, "session expired")
			return
		}
		u, err := s.Store.UserByID(sess.UserID)
		if err != nil || u.Disabled {
			writeErr(w, 401, "authentication required")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.originOK(r) {
				writeErr(w, 403, "origin not allowed")
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRF)) != 1 {
				writeErr(w, 403, "invalid CSRF token")
				return
			}
		}
		if roleRank[u.Role] < roleRank[minRole] {
			writeErr(w, 403, "insufficient permissions")
			return
		}
		if now.Sub(sess.LastSeen) > time.Minute {
			_ = s.Store.TouchSession(hash, now)
		}
		h(w, r, &reqCtx{user: u, hash: hash, ip: s.clientIP(r)})
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	_ = s.Store.DeleteSession(rc.hash)
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.SecureCookies, SameSite: http.SameSiteStrictMode})
	s.audit(rc.user.Username, "auth.logout", "", "success", "", rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	sess, err := s.Store.GetSession(rc.hash)
	if err != nil {
		writeErr(w, 401, "session expired")
		return
	}
	sec, _, _ := s.Store.TOTP(rc.user.ID)
	pk, _ := s.Store.Passkeys(rc.user.ID)
	rcn, _ := s.Store.RecoveryCount(rc.user.ID)
	writeJSON(w, 200, map[string]any{"id": rc.user.ID, "username": rc.user.Username, "role": rc.user.Role, "csrf": sess.CSRF, "totp": sec != "", "passkeys": len(pk), "recovery_codes": rcn})
}

func (s *Server) handleControllerInfo(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	writeJSON(w, 200, map[string]string{"ca_fingerprint": s.CA.Fingerprint(), "version": Version, "protocol": "TLS 1.3 mTLS (Ed25519) inside WSS, ALPN raynodes/1"})
}

type nodeView struct {
	*store.Node
	Online         bool              `json:"online"`
	ConnectedSince *time.Time        `json:"connected_since,omitempty"`
	LatencyMs      *float64          `json:"latency_ms,omitempty"`
	Encryption     string            `json:"encryption,omitempty"`
	Hello          *protocol.Hello   `json:"hello,omitempty"`
	Metrics        *protocol.Metrics `json:"metrics,omitempty"`
	Docker         *dockerSummary    `json:"docker,omitempty"`
	Updates        *updateSummary    `json:"updates,omitempty"`
	Perms          []string          `json:"perms"`
}

func (s *Server) views(u *store.User) ([]nodeView, error) {
	nodes, err := s.Store.ListNodes()
	if err != nil {
		return nil, err
	}
	out := make([]nodeView, 0, len(nodes))
	for _, n := range nodes {
		if !s.can(u, n.ID, protocol.CapMonitor) {
			continue
		}
		v := nodeView{Node: n, Perms: []string{}}
		for _, c := range protocol.AllCaps {
			if s.can(u, n.ID, c) {
				v.Perms = append(v.Perms, c)
			}
		}
		if ac := s.hub.get(n.ID); ac != nil {
			v.Online = true
			since := ac.since
			v.ConnectedSince = &since
			v.Encryption = ac.cipher
			ac.mu.Lock()
			v.Hello, v.Metrics, v.Docker, v.Updates = ac.hello, ac.metrics, ac.docker, ac.updates
			if ac.rtt > 0 {
				ms := float64(ac.rtt.Microseconds()) / 1000
				v.LatencyMs = &ms
			}
			ac.mu.Unlock()
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	v, err := s.views(rc.user)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	v, err := s.views(rc.user)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	online := 0
	for _, n := range v {
		if n.Online {
			online++
		}
	}
	alerts, _ := s.Store.Alerts(true, 1000)
	na := 0
	for _, a := range alerts {
		if s.can(rc.user, a.NodeID, protocol.CapMonitor) {
			na++
		}
	}
	writeJSON(w, 200, map[string]any{"total": len(v), "online": online, "offline": len(v) - online, "pending_enrolments": s.pairing.Len(), "active_alerts": na, "nodes": v})
}

func (s *Server) handleNodeMetrics(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if !s.can(rc.user, r.PathValue("id"), protocol.CapMonitor) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 || hours > 24*90 {
		hours = 1
	}
	rows, err := s.Store.QueryMetrics(r.PathValue("id"), s.now().Add(-time.Duration(hours)*time.Hour), 5000)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte("[" + strings.Join(rows, ",") + "]"))
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req confirm
	if !decode(w, r, &req) || !s.reauth(w, rc, req) {
		return
	}
	id := r.PathValue("id")
	if err := s.Store.RevokeNode(id, s.now()); err != nil {
		s.audit(rc.user.Username, "node.revoke", id, "failure", err.Error(), rc.ip)
		writeErr(w, 404, "node not found")
		return
	}
	s.hub.disconnect(id)
	s.audit(rc.user.Username, "node.revoke", id, "success", "", rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) pairFailure(rc *reqCtx, action string) {
	s.lookupLim.Hit("u:" + rc.user.Username)
	s.pairFailGlobal.Hit("global")
	s.audit(rc.user.Username, action, "", "failure", "unknown or expired code", rc.ip)
}

func (s *Server) pairBlocked(w http.ResponseWriter, rc *reqCtx) bool {
	if s.lookupLim.Blocked("u:"+rc.user.Username) || s.pairFailGlobal.Blocked("global") {
		writeErr(w, 429, "too many failed pairing attempts; try again later")
		return true
	}
	return false
}

func (s *Server) handlePairLookup(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct{ Code string }
	if !decode(w, r, &req) || s.pairBlocked(w, rc) {
		return
	}
	p, err := s.pairing.Lookup(req.Code)
	if err != nil {
		s.pairFailure(rc, "pairing.lookup")
		writeErr(w, 404, pairing.ErrNotFound.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hostname": p.Hostname, "fingerprint": p.Fingerprint, "remote_addr": p.RemoteAddr,
		"os": p.OS, "arch": p.Arch, "agent_version": p.AgentVersion, "expires_at": p.ExpiresAt})
}

func (s *Server) handlePairApprove(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Code, Fingerprint string
		confirm
	}
	if !decode(w, r, &req) || s.pairBlocked(w, rc) || !s.reauth(w, rc, req.confirm) {
		return
	}
	// The admin must approve the exact key they reviewed.
	p, err := s.pairing.Lookup(req.Code)
	if err != nil {
		s.pairFailure(rc, "pairing.approve")
		writeErr(w, 404, pairing.ErrNotFound.Error())
		return
	}
	if req.Fingerprint != p.Fingerprint {
		writeErr(w, 409, "fingerprint does not match the reviewed device")
		return
	}
	if p, err = s.pairing.Take(req.Code); err != nil {
		writeErr(w, 404, pairing.ErrNotFound.Error())
		return
	}
	if dup, _ := s.Store.ActiveNodeWithKey(p.PublicKey); dup {
		p.Result <- pairing.Decision{}
		writeErr(w, 409, "a node with this key is already enrolled")
		return
	}
	now := s.now()
	id := "n_" + randomHex(10)
	cert, err := s.CA.IssueNode(p.PublicKey, id, now)
	if err == nil {
		err = s.Store.CreateNode(&store.Node{ID: id, Hostname: p.Hostname, PublicKey: p.PublicKey, Fingerprint: p.Fingerprint,
			CertSerial: cert.SerialNumber.String(), CertNotAfter: cert.NotAfter, CreatedAt: now, ApprovedBy: rc.user.Username,
			OS: p.OS, Arch: p.Arch, AgentVersion: p.AgentVersion})
	}
	if err != nil {
		p.Result <- pairing.Decision{}
		s.audit(rc.user.Username, "pairing.approve", p.Hostname, "failure", err.Error(), rc.ip)
		writeErr(w, 500, "internal error")
		return
	}
	p.Result <- pairing.Decision{Approved: true, NodeID: id, CertPEM: string(pki.EncodeCertPEM(cert))}
	s.audit(rc.user.Username, "pairing.approve", id, "success", "hostname="+p.Hostname+" fingerprint="+p.Fingerprint, rc.ip)
	writeJSON(w, 200, map[string]string{"node_id": id})
}

func (s *Server) handlePairDeny(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct{ Code string }
	if !decode(w, r, &req) || s.pairBlocked(w, rc) {
		return
	}
	p, err := s.pairing.Take(req.Code)
	if err != nil {
		s.pairFailure(rc, "pairing.deny")
		writeErr(w, 404, pairing.ErrNotFound.Error())
		return
	}
	p.Result <- pairing.Decision{}
	s.audit(rc.user.Username, "pairing.deny", p.Hostname, "success", "fingerprint="+p.Fingerprint, rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	e, err := s.Store.ListAudit(500)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, e)
}
