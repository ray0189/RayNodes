package server

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/raynodes/raynodes/controller/auth"
	"github.com/raynodes/raynodes/controller/store"
	rnproto "github.com/raynodes/raynodes/protocol"
)

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$`)

// ---- login

func (s *Server) startSession(w http.ResponseWriter, u *store.User, ip, method string) {
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	now := s.now()
	csrf := randomHex(32)
	if err := s.Store.CreateSession(sha(tok), u.ID, csrf, now, now.Add(sessionAbsolute), ip); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: base64.RawURLEncoding.EncodeToString(tok), Path: "/",
		HttpOnly: true, Secure: s.cfg.SecureCookies, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionAbsolute.Seconds())})
	s.audit(u.Username, "auth.login", "", "success", method, ip)
	writeJSON(w, 200, map[string]any{"username": u.Username, "role": u.Role, "csrf": csrf})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.originOK(r) {
		writeErr(w, 403, "origin not allowed")
		return
	}
	var req struct {
		Username     string `json:"username"`
		Password     string `json:"password"`
		TOTP         string `json:"totp"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	ukey := "u:" + strings.ToLower(req.Username)
	if s.loginLim.Blocked(ip) || s.loginLim.Blocked(ukey) {
		s.audit(req.Username, "auth.login", "", "rate_limited", "", ip)
		writeErr(w, 429, "too many attempts; try again later")
		return
	}
	fail := func(msg string) {
		s.loginLim.Hit(ip)
		s.loginLim.Hit(ukey)
		s.audit(req.Username, "auth.login", "", "failure", msg, ip)
		writeErr(w, 401, "invalid username, password or code")
	}
	u, err := s.Store.UserByName(req.Username)
	if err != nil {
		auth.DummyVerify(req.Password)
		fail("unknown user")
		return
	}
	if auth.VerifyPassword(req.Password, u.PasswordHash) != nil || u.Disabled {
		fail("bad password")
		return
	}
	secret, _, _ := s.Store.TOTP(u.ID)
	if secret != "" {
		switch {
		case req.RecoveryCode != "":
			if ok, _ := s.Store.UseRecoveryCode(u.ID, recoveryHash(req.RecoveryCode)); !ok {
				fail("bad recovery code")
				return
			}
			s.audit(u.Username, "auth.recovery_code_used", "", "success", "", ip)
		case req.TOTP != "":
			if !s.checkTOTP(u.ID, secret, req.TOTP) {
				fail("bad totp")
				return
			}
		default:
			writeJSON(w, 401, map[string]any{"error": "two-factor code required", "totp_required": true})
			return
		}
	}
	s.loginLim.Reset(ukey)
	s.startSession(w, u, ip, "password")
}

// checkTOTP validates a 6-digit code within ±1 step and refuses reuse of a step.
func (s *Server) checkTOTP(uid int64, secret, code string) bool {
	code = strings.TrimSpace(code)
	now := s.now()
	for _, d := range []int64{-1, 0, 1} {
		t := now.Add(time.Duration(d*30) * time.Second)
		want, err := totp.GenerateCodeCustom(secret, t, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err != nil || subtle.ConstantTimeCompare([]byte(want), []byte(code)) != 1 {
			continue
		}
		ok, err := s.Store.UseTOTPStep(uid, t.Unix()/30)
		return ok && err == nil
	}
	return false
}

// reauth re-verifies the user for sensitive actions: password, plus TOTP if enrolled.
func (s *Server) reauth(w http.ResponseWriter, rc *reqCtx, c confirm) bool {
	key := "u:" + rc.user.Username
	if s.reauthLim.Blocked(key) {
		writeErr(w, 429, "too many attempts; try again later")
		return false
	}
	ok := auth.VerifyPassword(c.Password, rc.user.PasswordHash) == nil
	if ok {
		if secret, _, _ := s.Store.TOTP(rc.user.ID); secret != "" {
			ok = s.checkTOTP(rc.user.ID, secret, c.TOTP)
		}
	}
	if !ok {
		s.reauthLim.Hit(key)
		s.audit(rc.user.Username, "auth.reauth", "", "failure", "", rc.ip)
		writeErr(w, 401, "re-authentication failed")
		return false
	}
	return true
}

// ---- self service

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		confirm
		New string `json:"new_password"`
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	h, err := auth.HashPassword(req.New, s.cfg.Argon)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.Store.UpdateUser(rc.user.ID, nil, nil, &h)
	s.Store.DeleteUserSessions(rc.user.ID, rc.hash)
	s.audit(rc.user.Username, "user.password_change", rc.user.Username, "success", "other sessions revoked", rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	l, err := s.Store.UserSessions(rc.user.ID, rc.hash)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, l)
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	s.Store.DeleteUserSessions(rc.user.ID, rc.hash)
	s.audit(rc.user.Username, "session.revoke_others", "", "success", "", rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- TOTP

type pendingTOTP struct {
	secret  string
	expires time.Time
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	if sec, _, _ := s.Store.TOTP(rc.user.ID); sec != "" {
		writeErr(w, 409, "two-factor authentication is already enabled; disable it first")
		return
	}
	host := "RayNodes"
	if u, err := url.Parse(s.cfg.PublicOrigin); err == nil && u.Host != "" {
		host = u.Host
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "RayNodes (" + host + ")", AccountName: rc.user.Username, SecretSize: 20})
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	img, err := key.Image(240, 240)
	var qr string
	if err == nil {
		var b bytes.Buffer
		png.Encode(&b, img)
		qr = "data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())
	}
	s.mfaMu.Lock()
	s.pendingTOTP[rc.user.ID] = pendingTOTP{secret: key.Secret(), expires: time.Now().Add(10 * time.Minute)}
	s.mfaMu.Unlock()
	writeJSON(w, 200, map[string]string{"secret": key.Secret(), "otpauth": key.URL(), "qr": qr})
}

func newRecoveryCodes() ([]string, [][]byte) {
	var codes []string
	var hashes [][]byte
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	for i := 0; i < 10; i++ {
		b := make([]byte, 10)
		rand.Read(b)
		c := strings.ToLower(enc.EncodeToString(b)) // 80 bits
		c = c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:16]
		codes = append(codes, c)
		hashes = append(hashes, recoveryHash(c))
	}
	return codes, hashes
}

func recoveryHash(c string) []byte {
	c = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c), "-", ""))
	return sha([]byte("raynodes-recovery\x00" + c))
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, confirm{Password: req.Password, TOTP: req.Code}) {
		return
	}
	s.mfaMu.Lock()
	p, ok := s.pendingTOTP[rc.user.ID]
	delete(s.pendingTOTP, rc.user.ID)
	s.mfaMu.Unlock()
	if !ok || time.Now().After(p.expires) || !totp.Validate(strings.TrimSpace(req.Code), p.secret) {
		writeErr(w, 400, "code does not match; start setup again")
		return
	}
	s.Store.SetTOTP(rc.user.ID, p.secret)
	s.checkTOTP(rc.user.ID, p.secret, req.Code) // burn this step
	codes, hashes := newRecoveryCodes()
	s.Store.SetRecoveryCodes(rc.user.ID, hashes)
	s.audit(rc.user.Username, "mfa.totp_enable", rc.user.Username, "success", "", rc.ip)
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req confirm
	if !decode(w, r, &req) || !s.reauth(w, rc, req) {
		return
	}
	s.Store.SetTOTP(rc.user.ID, "")
	s.Store.SetRecoveryCodes(rc.user.ID, nil)
	s.audit(rc.user.Username, "mfa.totp_disable", rc.user.Username, "success", "", rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleRecoveryRegenerate(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req confirm
	if !decode(w, r, &req) || !s.reauth(w, rc, req) {
		return
	}
	codes, hashes := newRecoveryCodes()
	s.Store.SetRecoveryCodes(rc.user.ID, hashes)
	s.audit(rc.user.Username, "mfa.recovery_regenerate", rc.user.Username, "success", "", rc.ip)
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

// ---- passkeys (WebAuthn)

type waUser struct {
	u      *store.User
	handle []byte
	creds  []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte                         { return w.handle }
func (w *waUser) WebAuthnName() string                       { return w.u.Username }
func (w *waUser) WebAuthnDisplayName() string                { return w.u.Username }
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

func (s *Server) loadWAUser(u *store.User) (*waUser, error) {
	h, err := s.Store.WebAuthnHandle(u.ID, func() []byte { b := make([]byte, 32); rand.Read(b); return b })
	if err != nil {
		return nil, err
	}
	pks, err := s.Store.Passkeys(u.ID)
	if err != nil {
		return nil, err
	}
	wu := &waUser{u: u, handle: h}
	for _, p := range pks {
		var c webauthn.Credential
		if json.Unmarshal([]byte(p.Data), &c) == nil {
			wu.creds = append(wu.creds, c)
		}
	}
	return wu, nil
}

func (s *Server) webauthn() (*webauthn.WebAuthn, error) {
	u, err := url.Parse(s.cfg.PublicOrigin)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("public origin not configured")
	}
	return webauthn.New(&webauthn.Config{RPDisplayName: "RayNodes", RPID: u.Hostname(), RPOrigins: []string{s.cfg.PublicOrigin}})
}

type waSession struct {
	data    webauthn.SessionData
	userID  int64
	name    string
	expires time.Time
}

type waSessions struct {
	mu sync.Mutex
	m  map[string]waSession
}

func (w *waSessions) put(k string, v waSession) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m == nil {
		w.m = map[string]waSession{}
	}
	for key, x := range w.m {
		if time.Now().After(x.expires) {
			delete(w.m, key)
		}
	}
	w.m[k] = v
}

func (w *waSessions) take(k string) (waSession, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	v, ok := w.m[k]
	delete(w.m, k)
	return v, ok && time.Now().Before(v.expires)
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		confirm
		Name string `json:"name"`
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	wu, err := s.loadWAUser(rc.user)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	var excl []protocol.CredentialDescriptor
	for _, c := range wu.creds {
		excl = append(excl, c.Descriptor())
	}
	opts, sd, err := wa.BeginRegistration(wu, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired), webauthn.WithExclusions(excl))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	k := randomHex(16)
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		name = "Passkey"
	}
	s.waSess.put(k, waSession{data: *sd, userID: rc.user.ID, name: name, expires: time.Now().Add(5 * time.Minute)})
	writeJSON(w, 200, map[string]any{"session": k, "options": opts})
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	sess, ok := s.waSess.take(r.URL.Query().Get("session"))
	if !ok || sess.userID != rc.user.ID {
		writeErr(w, 400, "registration session expired")
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	wu, err := s.loadWAUser(rc.user)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	cred, err := wa.FinishRegistration(wu, sess.data, r)
	if err != nil {
		s.audit(rc.user.Username, "mfa.passkey_add", "", "failure", err.Error(), rc.ip)
		writeErr(w, 400, "passkey verification failed")
		return
	}
	b, _ := json.Marshal(cred)
	if err := s.Store.AddPasskey(rc.user.ID, cred.ID, sess.name, string(b)); err != nil {
		writeErr(w, 409, "passkey already registered")
		return
	}
	s.audit(rc.user.Username, "mfa.passkey_add", sess.name, "success", "", rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handlePasskeys(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	l, err := s.Store.Passkeys(rc.user.ID)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, l)
}

func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		confirm
		ID []byte `json:"id"`
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	if err := s.Store.DeletePasskey(rc.user.ID, req.ID); err != nil {
		writeErr(w, 404, "not found")
		return
	}
	s.audit(rc.user.Username, "mfa.passkey_remove", "", "success", "", rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.originOK(r) {
		writeErr(w, 403, "origin not allowed")
		return
	}
	if s.loginLim.Blocked(ip) {
		writeErr(w, 429, "too many attempts; try again later")
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	opts, sd, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	k := randomHex(16)
	s.waSess.put(k, waSession{data: *sd, expires: time.Now().Add(2 * time.Minute)})
	writeJSON(w, 200, map[string]any{"session": k, "options": opts})
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.originOK(r) {
		writeErr(w, 403, "origin not allowed")
		return
	}
	sess, ok := s.waSess.take(r.URL.Query().Get("session"))
	if !ok {
		writeErr(w, 400, "login session expired")
		return
	}
	wa, err := s.webauthn()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var found *waUser
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	cred, err := wa.FinishDiscoverableLogin(func(rawID, handle []byte) (webauthn.User, error) {
		u, err := s.Store.UserByHandle(handle)
		if err != nil || u.Disabled {
			return nil, errors.New("unknown user")
		}
		found, err = s.loadWAUser(u)
		return found, err
	}, sess.data, r)
	if err != nil || found == nil {
		s.loginLim.Hit(ip)
		s.audit("", "auth.login", "", "failure", "passkey", ip)
		writeErr(w, 401, "passkey sign-in failed")
		return
	}
	b, _ := json.Marshal(cred)
	s.Store.UpdatePasskey(cred.ID, string(b))
	s.startSession(w, found.u, ip, "passkey")
}

// ---- user administration

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	l, err := s.Store.ListUsers()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, l)
}

func validRole(r string) bool { return r == "admin" || r == "operator" || r == "viewer" }

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		confirm
		Username    string `json:"username"`
		NewPassword string `json:"new_password"`
		Role        string `json:"role"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !usernameRE.MatchString(req.Username) || !validRole(req.Role) {
		writeErr(w, 400, "invalid username or role")
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	h, err := auth.HashPassword(req.NewPassword, s.cfg.Argon)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.Store.CreateUser(req.Username, h, req.Role); err != nil {
		writeErr(w, 409, "username already exists")
		return
	}
	s.audit(rc.user.Username, "user.create", req.Username, "success", "role="+req.Role, rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	id, _ := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	var req struct {
		confirm
		Role        *string       `json:"role"`
		Disabled    *bool         `json:"disabled"`
		NewPassword *string       `json:"new_password"`
		ResetMFA    bool          `json:"reset_mfa"`
		Grants      []store.Grant `json:"grants"`
		Delete      bool          `json:"delete"`
	}
	if !decode(w, r, &req) {
		return
	}
	target, err := s.Store.UserByID(id)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	if req.Role != nil && !validRole(*req.Role) {
		writeErr(w, 400, "invalid role")
		return
	}
	for i, g := range req.Grants {
		if g.NodeID == "" {
			writeErr(w, 400, "grant needs node_id")
			return
		}
		for _, c := range g.Caps {
			if !validCap(c) {
				writeErr(w, 400, "invalid capability "+c)
				return
			}
		}
		req.Grants[i] = g
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	demote := (req.Role != nil && *req.Role != "admin") || (req.Disabled != nil && *req.Disabled) || req.Delete
	if target.Role == "admin" && demote {
		if n, _ := s.Store.CountAdmins(); n <= 1 {
			writeErr(w, 409, "cannot remove the last administrator")
			return
		}
	}
	if req.Delete {
		if id == rc.user.ID {
			writeErr(w, 409, "cannot delete yourself")
			return
		}
		s.Store.DeleteUser(id)
		s.audit(rc.user.Username, "user.delete", target.Username, "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	var hash *string
	if req.NewPassword != nil {
		h, err := auth.HashPassword(*req.NewPassword, s.cfg.Argon)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		hash = &h
	}
	if err := s.Store.UpdateUser(id, req.Role, req.Disabled, hash); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if req.Grants != nil {
		s.Store.SetGrants(id, req.Grants)
	}
	if req.ResetMFA {
		s.Store.SetTOTP(id, "")
		s.Store.SetRecoveryCodes(id, nil)
		if pks, _ := s.Store.Passkeys(id); pks != nil {
			for _, p := range pks {
				s.Store.DeletePasskey(id, p.ID)
			}
		}
	}
	if req.Role != nil || req.Disabled != nil || hash != nil || req.ResetMFA {
		s.Store.DeleteUserSessions(id, nil) // force re-login with new privileges
	}
	b, _ := json.Marshal(req.Grants)
	s.audit(rc.user.Username, "user.update", target.Username, "success", fmt.Sprintf("role=%v disabled=%v pw=%v mfa_reset=%v grants=%s", deref(req.Role), derefB(req.Disabled), hash != nil, req.ResetMFA, truncate(string(b), 300)), rc.ip)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func validCap(c string) bool {
	for _, x := range rnproto.AllCaps {
		if x == c {
			return true
		}
	}
	return false
}

func deref(p *string) string {
	if p == nil {
		return "-"
	}
	return *p
}

func derefB(p *bool) string {
	if p == nil {
		return "-"
	}
	return strconv.FormatBool(*p)
}

var _ = binary.BigEndian
