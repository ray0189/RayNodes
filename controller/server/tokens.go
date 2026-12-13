package server

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
	"github.com/raynodes/raynodes/security/pki"
)

// EnrolTokenTTL bounds how long a generated install command works.
const EnrolTokenTTL = 10 * time.Minute

var agentURLRE = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

func tokenHash(raw []byte) []byte {
	h := sha256.Sum256(append([]byte("raynodes-enrol-token\x00"), raw...))
	return h[:]
}

func (s *Server) agentURL() string {
	if s.cfg.AgentURL != "" {
		return s.cfg.AgentURL
	}
	return s.Store.Setting("agent_url", "")
}

// releasePubKeyLine returns the single base64 line of the Ed25519 SPKI PEM.
func releasePubKeyLine() string {
	var body []string
	for _, l := range strings.Split(strings.TrimSpace(ReleasePubKey), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "-----") {
			body = append(body, l)
		}
	}
	if len(body) != 1 {
		return ""
	}
	return body[0]
}

var shellSafeRE = regexp.MustCompile(`^[A-Za-z0-9._:/=+-]+$`)

// installCommand renders the one-paste install command. Every interpolated
// value is validated to be shell-safe. The token is delivered on stdin via a
// quoted heredoc, so it never appears in argv, environment, URLs or logs; the
// leading space and history cleanup keep it out of shell history, and it is
// single-use with a short lifetime regardless.
func installCommand(agentURL, caFP, mode, token string) (string, error) {
	pub := releasePubKeyLine()
	base := "https://github.com/" + ReleaseRepo + "/releases/download/" + Version
	for _, v := range []string{pub, base, agentURL, caFP, mode, token, Version} {
		if !shellSafeRE.MatchString(v) {
			return "", fmt.Errorf("refusing to build install command with unsafe value")
		}
	}
	return fmt.Sprintf(` { case "$(history 1 2>/dev/null)" in *raynodes-join*) history -d -1 2>/dev/null;; esac; } ; `+
		`d="$(mktemp -d)" && cd "$d" && curl -fsSLO %[1]s/install.sh && curl -fsSLO %[1]s/install.sh.sig && `+
		`printf '%%s\n' '-----BEGIN PUBLIC KEY-----' '%[2]s' '-----END PUBLIC KEY-----' > release.pub && `+
		`openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in install.sh -sigfile install.sh.sig && `+
		`s=; [ "$(id -u)" -eq 0 ] || s=sudo; $s env RAYNODES_VERSION=%[3]s bash install.sh --join <<'raynodes-join'
controller=%[4]s
fingerprint=%[5]s
mode=%[6]s
token=%[7]s
raynodes-join`, base, pub, Version, agentURL, caFP, mode, token), nil
}

func (s *Server) handleEnrolTokenCreate(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Mode     string `json:"mode"`
		AgentURL string `json:"agent_url"`
		confirm
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Mode != "full" && req.Mode != "monitor" {
		writeErr(w, 400, "mode must be full or monitor")
		return
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	if req.AgentURL != "" && s.cfg.AgentURL == "" {
		if !agentURLRE.MatchString(req.AgentURL) {
			writeErr(w, 400, "agent URL must be https://hostname")
			return
		}
		_ = s.Store.SetSetting("agent_url", req.AgentURL)
		s.audit(rc.user.Username, "settings.agent_url", req.AgentURL, "success", "", rc.ip)
	}
	agentURL := s.agentURL()
	if agentURL == "" {
		writeJSON(w, 409, map[string]any{"error": "set the public agent URL first", "need_agent_url": true})
		return
	}
	if Version == "dev" || ReleaseRepo == "" || releasePubKeyLine() == "" {
		writeErr(w, 409, "install commands require a signed release build of the controller; update the controller first")
		return
	}
	raw := make([]byte, protocol.EnrolTokenBytes)
	if _, err := randRead(raw); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	id := "et_" + randomHex(8)
	cmd, err := installCommand(agentURL, s.CA.Fingerprint(), req.Mode, token)
	if err == nil {
		err = s.Store.CreateEnrolToken(id, tokenHash(raw), req.Mode, rc.user.Username, now, now.Add(EnrolTokenTTL))
	}
	if err != nil {
		s.audit(rc.user.Username, "enrol_token.create", id, "failure", err.Error(), rc.ip)
		writeErr(w, 500, "could not create install command")
		return
	}
	s.audit(rc.user.Username, "enrol_token.create", id, "success", "mode="+req.Mode+" expires="+now.Add(EnrolTokenTTL).UTC().Format(time.RFC3339), rc.ip)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"id": id, "mode": req.Mode, "expires_at": now.Add(EnrolTokenTTL), "command": cmd, "agent_url": agentURL})
}

func (s *Server) handleEnrolTokenStatus(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	t, err := s.Store.GetEnrolToken(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	status := "pending"
	switch {
	case t.NodeID != "":
		status = "connected"
	case t.UsedAt != nil:
		status = "used"
	case !s.now().Before(t.ExpiresAt):
		status = "expired"
	}
	res := map[string]any{"id": t.ID, "status": status, "node_id": t.NodeID, "expires_at": t.ExpiresAt}
	if t.NodeID != "" {
		if n, err := s.Store.GetNode(t.NodeID); err == nil {
			res["hostname"] = n.Hostname
			res["online"] = s.hub.get(t.NodeID) != nil
		}
	}
	writeJSON(w, 200, res)
}

// enrolWithToken completes an enrolment pre-authorised by an administrator's
// install command. Proof of possession was already verified by the caller.
func (s *Server) enrolWithToken(tc *tls.Conn, req *protocol.EnrolRequest, fp, ip string) {
	deny := func(reason string) {
		s.audit("node", "enrol_token.use", req.Hostname, "failure", reason+" fingerprint="+fp, ip)
		_ = frame.WriteJSON(tc, protocol.EnrolResult{Status: "denied"})
	}
	raw, err := base64.RawURLEncoding.DecodeString(req.Token)
	req.Token = ""
	if err != nil || len(raw) != protocol.EnrolTokenBytes {
		deny("malformed token")
		return
	}
	now := s.now()
	t, err := s.Store.ConsumeEnrolToken(tokenHash(raw), ip, now)
	if err != nil {
		deny("invalid, expired or already used token")
		return
	}
	if dup, _ := s.Store.ActiveNodeWithKey(req.PublicKey); dup {
		deny("key already enrolled (token " + t.ID + " consumed)")
		return
	}
	id := "n_" + randomHex(10)
	cert, err := s.CA.IssueNode(req.PublicKey, id, now)
	if err == nil {
		err = s.Store.CreateNode(&store.Node{ID: id, Hostname: req.Hostname, PublicKey: req.PublicKey, Fingerprint: fp,
			CertSerial: cert.SerialNumber.String(), CertNotAfter: cert.NotAfter, CreatedAt: now,
			ApprovedBy: t.CreatedBy + " (install command)", OS: req.OS, Arch: req.Arch, AgentVersion: req.AgentVersion})
	}
	if err != nil {
		s.log.Error("token enrolment failed", "err", err)
		deny("internal error")
		return
	}
	_ = s.Store.SetEnrolTokenNode(t.ID, id)
	if err := frame.WriteJSON(tc, protocol.EnrolResult{Status: "approved", NodeID: id, CertPEM: string(pki.EncodeCertPEM(cert))}); err != nil {
		_ = s.Store.RevokeNode(id, s.now())
		s.audit("system", "node.revoke", id, "success", "certificate delivery failed", ip)
		return
	}
	s.audit("node", "enrol_token.use", id, "success",
		fmt.Sprintf("hostname=%s fingerprint=%s token=%s mode=%s authorised_by=%s", req.Hostname, fp, t.ID, t.Mode, t.CreatedBy), ip)
	tc.Close()
}
