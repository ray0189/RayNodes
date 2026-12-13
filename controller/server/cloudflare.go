package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/raynodes/raynodes/controller/cloudflare"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/security/identity"
)

// cfBase is the Cloudflare API base URL. Only tests change it.
var cfBase = cloudflare.DefaultBase

// SetCloudflareBaseForTest points the integration at a fake API (tests only).
func SetCloudflareBaseForTest(u string) { cfBase = u }

const cfPurpose = "cloudflare-api-token"

var (
	cfTokenRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)
	cfIDRE      = regexp.MustCompile(`^[a-f0-9-]{32,36}$`)
	cfServiceRE = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+:[0-9]{1,5}$`)
	cfNameRE    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,60}$`)
)

func (s *Server) cfClient() (*cloudflare.Client, string, error) {
	sealed := s.Store.Setting("cf_token", "")
	if sealed == "" {
		return nil, "", errors.New("connect a Cloudflare API token first")
	}
	tok, err := s.unseal(sealed, cfPurpose)
	if err != nil {
		return nil, "", errors.New("stored Cloudflare token cannot be decrypted; connect it again")
	}
	c := cloudflare.New(tok)
	c.Base = cfBase
	return c, s.Store.Setting("cf_account", ""), nil
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" {
		return ""
	}
	return p.Hostname()
}

// cfHosts are the two hostnames RayNodes publishes: fixed by configuration,
// never free-form, so the integration can only ever touch these names.
func (s *Server) cfHosts() (dash, agent string, err error) {
	dash, agent = hostOf(s.cfg.PublicOrigin), hostOf(s.agentURL())
	if dash == "" || agent == "" {
		return "", "", errors.New("the dashboard and agent URLs must both be https:// hostnames (set the agent URL in Devices > Add Device)")
	}
	return dash, agent, nil
}

func (s *Server) handleCFStatus(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	sealed := s.Store.Setting("cf_token", "")
	managed, _ := s.Store.CFManagedList()
	dash, agent, _ := s.cfHosts()
	writeJSON(w, 200, map[string]any{
		"connected": sealed != "", "account_id": s.Store.Setting("cf_account", ""), "account_name": s.Store.Setting("cf_account_name", ""),
		"managed": managed, "dashboard_host": dash, "agent_host": agent,
		"tunnel_token_file": fileExists(filepath.Join(s.cfg.DataDir, "cloudflared", "token")),
	})
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func (s *Server) handleCFToken(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Token     string `json:"token"`
		AccountID string `json:"account_id"`
		Remove    bool   `json:"remove"`
		confirm
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	if req.Remove {
		_ = s.Store.SetSetting("cf_token", "")
		_ = s.Store.SetSetting("cf_account", "")
		_ = s.Store.SetSetting("cf_account_name", "")
		s.audit(rc.user.Username, "cloudflare.disconnect", "", "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var c *cloudflare.Client
	if req.Token != "" {
		if !cfTokenRE.MatchString(req.Token) {
			writeErr(w, 400, "that does not look like a Cloudflare API token")
			return
		}
		c = cloudflare.New(req.Token)
		c.Base = cfBase
		if err := c.Verify(ctx); err != nil {
			s.audit(rc.user.Username, "cloudflare.connect", "", "failure", err.Error(), rc.ip)
			writeErr(w, 400, err.Error())
			return
		}
	} else {
		var err error
		if c, _, err = s.cfClient(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	accts, err := c.Accounts(ctx)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var chosen *cloudflare.Account
	for i := range accts {
		if accts[i].ID == req.AccountID || (req.AccountID == "" && len(accts) == 1) {
			chosen = &accts[i]
		}
	}
	if chosen == nil {
		writeJSON(w, 409, map[string]any{"error": "choose an account", "accounts": accts})
		return
	}
	if req.Token != "" {
		sealed, err := s.seal(req.Token, cfPurpose)
		if err != nil {
			writeErr(w, 500, "could not store token")
			return
		}
		_ = s.Store.SetSetting("cf_token", sealed)
	}
	_ = s.Store.SetSetting("cf_account", chosen.ID)
	_ = s.Store.SetSetting("cf_account_name", chosen.Name)
	s.audit(rc.user.Username, "cloudflare.connect", chosen.ID, "success", "account="+chosen.Name, rc.ip)
	writeJSON(w, 200, map[string]any{"ok": true, "account_id": chosen.ID, "account_name": chosen.Name})
}

func (s *Server) handleCFTunnels(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	c, acct, err := s.cfClient()
	if err != nil || acct == "" {
		writeErr(w, 400, "connect Cloudflare first")
		return
	}
	ts, err := c.Tunnels(r.Context(), acct)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if ts == nil {
		ts = []cloudflare.Tunnel{}
	}
	writeJSON(w, 200, ts)
}

type cfDNSState struct {
	Hostname string `json:"hostname"`
	State    string `json:"state"` // missing | ours | conflict
	Existing string `json:"existing,omitempty"`
	ZoneID   string `json:"-"`
}

type cfPlan struct {
	Tunnel   cloudflare.Tunnel       `json:"tunnel"`
	Service  string                  `json:"service"`
	Routes   []cloudflare.RouteState `json:"routes"`
	DNS      []cfDNSState            `json:"dns"`
	CanApply bool                    `json:"can_apply"`
	Nothing  bool                    `json:"nothing_to_do"`
	Problems []string                `json:"problems"`
	Warnings []string                `json:"warnings"`
}

func (s *Server) cfPlan(ctx context.Context, c *cloudflare.Client, acct, tunnelID, service string) (*cfPlan, []cloudflare.Route, error) {
	dash, agent, err := s.cfHosts()
	if err != nil {
		return nil, nil, err
	}
	ts, err := c.Tunnels(ctx, acct)
	if err != nil {
		return nil, nil, err
	}
	p := &cfPlan{Service: service, Problems: []string{}, Warnings: []string{}}
	found := false
	for _, t := range ts {
		if t.ID == tunnelID {
			p.Tunnel, found = t, true
		}
	}
	if !found {
		return nil, nil, errors.New("tunnel not found in this account")
	}
	routes := []cloudflare.Route{{Hostname: dash, Service: service}, {Hostname: agent, Service: service}}
	if !p.Tunnel.RemoteConfig {
		p.Problems = append(p.Problems, "This tunnel is configured locally (config.yml), so Cloudflare's API cannot change it. Add the two hostnames to its config file instead, or pick a dashboard-managed tunnel.")
	} else {
		cfg, err := c.TunnelConfig(ctx, acct, tunnelID)
		if err != nil {
			return nil, nil, err
		}
		if p.Routes, err = cloudflare.Inspect(cfg, routes); err != nil {
			return nil, nil, err
		}
		for _, st := range p.Routes {
			if st.State == "conflict" {
				p.Problems = append(p.Problems, fmt.Sprintf("%s is already routed to %s in this tunnel. RayNodes will not change existing routes.", st.Hostname, st.Existing))
			}
			if st.Shadow != "" && st.State == "missing" {
				p.Warnings = append(p.Warnings, fmt.Sprintf("%s is currently matched by the wildcard rule %s; RayNodes' exact rule will take precedence for this one hostname.", st.Hostname, st.Shadow))
			}
		}
	}
	for _, h := range []string{dash, agent} {
		d := cfDNSState{Hostname: h, State: "missing"}
		z, err := c.ZoneFor(ctx, h)
		if err != nil {
			p.Problems = append(p.Problems, err.Error())
			p.DNS = append(p.DNS, d)
			continue
		}
		d.ZoneID = z.ID
		recs, err := c.Records(ctx, z.ID, h)
		if err != nil {
			return nil, nil, err
		}
		for _, rec := range recs {
			if rec.Type == "CNAME" && strings.EqualFold(rec.Content, cloudflare.TunnelTarget(tunnelID)) {
				d.State = "ours"
			} else {
				d.State, d.Existing = "conflict", rec.Type+" "+rec.Content
				p.Problems = append(p.Problems, fmt.Sprintf("DNS for %s already exists (%s). RayNodes will not change existing DNS records.", h, d.Existing))
			}
		}
		p.DNS = append(p.DNS, d)
	}
	p.CanApply = len(p.Problems) == 0
	p.Nothing = p.CanApply
	for _, st := range p.Routes {
		if st.State == "missing" {
			p.Nothing = false
		}
	}
	for _, d := range p.DNS {
		if d.State == "missing" {
			p.Nothing = false
		}
	}
	return p, routes, nil
}

type cfReq struct {
	TunnelID string `json:"tunnel_id"`
	Service  string `json:"service"`
	confirm
}

func (s *Server) cfValidate(w http.ResponseWriter, req *cfReq) bool {
	if req.Service == "" {
		req.Service = "http://localhost:8443"
	}
	if !cfIDRE.MatchString(req.TunnelID) || !cfServiceRE.MatchString(req.Service) {
		writeErr(w, 400, "invalid tunnel or service URL (expected e.g. http://localhost:8443)")
		return false
	}
	return true
}

func (s *Server) handleCFPlan(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req cfReq
	if !decode(w, r, &req) || !s.cfValidate(w, &req) {
		return
	}
	c, acct, err := s.cfClient()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p, _, err := s.cfPlan(r.Context(), c, acct, req.TunnelID, req.Service)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) handleCFApply(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req cfReq
	if !decode(w, r, &req) || !s.cfValidate(w, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	c, acct, err := s.cfClient()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.cfApply(r.Context(), c, acct, req.TunnelID, req.Service, rc); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// cfApply adds RayNodes' routes and DNS records. Re-plans first (state may
// have changed since the preview) and rolls back its own additions on error.
func (s *Server) cfApply(ctx context.Context, c *cloudflare.Client, acct, tunnelID, service string, rc *reqCtx) error {
	p, routes, err := s.cfPlan(ctx, c, acct, tunnelID, service)
	if err != nil {
		return err
	}
	if !p.CanApply {
		return errors.New(strings.Join(p.Problems, " "))
	}
	var undo []func()
	rollback := func(cause error) error {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		s.audit(rc.user.Username, "cloudflare.publish", tunnelID, "failure", cause.Error(), rc.ip)
		return cause
	}
	cfg, err := c.TunnelConfig(ctx, acct, tunnelID)
	if err != nil {
		return err
	}
	newCfg, added, err := cloudflare.AddRoutes(cfg, routes)
	if err != nil {
		return rollback(err)
	}
	if len(added) > 0 {
		if err := c.PutTunnelConfig(ctx, acct, tunnelID, newCfg); err != nil {
			return rollback(err)
		}
		undo = append(undo, func() {
			if cur, err := c.TunnelConfig(context.Background(), acct, tunnelID); err == nil {
				if back, n, err := cloudflare.RemoveRoutes(cur, added); err == nil && n > 0 {
					_ = c.PutTunnelConfig(context.Background(), acct, tunnelID, back)
				}
			}
		})
	}
	var created []store.CFManaged
	for _, d := range p.DNS {
		if d.State != "missing" {
			continue
		}
		id, err := c.CreateTunnelCNAME(ctx, d.ZoneID, d.Hostname, tunnelID)
		if err != nil {
			return rollback(err)
		}
		zone := d.ZoneID
		undo = append(undo, func() { _ = c.DeleteRecord(context.Background(), zone, id) })
		created = append(created, store.CFManaged{Kind: "dns", AccountID: acct, TunnelID: tunnelID, ZoneID: d.ZoneID, RecordID: id, Hostname: d.Hostname})
	}
	for _, a := range added {
		_ = s.Store.AddCFManaged(&store.CFManaged{Kind: "ingress", AccountID: acct, TunnelID: tunnelID, Hostname: a.Hostname, Service: a.Service})
	}
	for i := range created {
		_ = s.Store.AddCFManaged(&created[i])
	}
	s.audit(rc.user.Username, "cloudflare.publish", tunnelID, "success",
		fmt.Sprintf("tunnel=%s routes_added=%d dns_created=%d service=%s", p.Tunnel.Name, len(added), len(created), service), rc.ip)
	return nil
}

func (s *Server) handleCFRemove(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req confirm
	if !decode(w, r, &req) || !s.reauth(w, rc, req) {
		return
	}
	c, _, err := s.cfClient()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	managed, _ := s.Store.CFManagedList()
	ctx := r.Context()
	var errs []string
	removed := 0
	byTunnel := map[[2]string][]store.CFManaged{}
	for _, m := range managed {
		switch m.Kind {
		case "dns":
			// Only delete the record if it is still exactly what RayNodes created.
			recs, err := c.Records(ctx, m.ZoneID, m.Hostname)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			still := false
			for _, rec := range recs {
				if rec.ID == m.RecordID && rec.Type == "CNAME" && strings.EqualFold(rec.Content, cloudflare.TunnelTarget(m.TunnelID)) {
					still = true
				}
			}
			if still {
				if err := c.DeleteRecord(ctx, m.ZoneID, m.RecordID); err != nil {
					errs = append(errs, err.Error())
					continue
				}
				removed++
			}
			_ = s.Store.DeleteCFManaged(m.ID)
		case "ingress":
			k := [2]string{m.AccountID, m.TunnelID}
			byTunnel[k] = append(byTunnel[k], m)
		}
	}
	for k, ms := range byTunnel {
		var routes []cloudflare.Route
		for _, m := range ms {
			routes = append(routes, cloudflare.Route{Hostname: m.Hostname, Service: m.Service})
		}
		cfg, err := c.TunnelConfig(ctx, k[0], k[1])
		if err == nil {
			var back []byte
			var n int
			if back, n, err = cloudflare.RemoveRoutes(cfg, routes); err == nil && n > 0 {
				err = c.PutTunnelConfig(ctx, k[0], k[1], back)
				removed += n
			}
		}
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		for _, m := range ms {
			_ = s.Store.DeleteCFManaged(m.ID)
		}
	}
	outcome := "success"
	if len(errs) > 0 {
		outcome = "failure"
	}
	s.audit(rc.user.Username, "cloudflare.unpublish", "", outcome, fmt.Sprintf("removed=%d %s", removed, strings.Join(errs, "; ")), rc.ip)
	if len(errs) > 0 {
		writeErr(w, 502, strings.Join(errs, "; "))
		return
	}
	writeJSON(w, 200, map[string]int{"removed": removed})
}

// handleCFCreateTunnel creates a new, dashboard-managed tunnel just for
// RayNodes, stores its connector token in a 0600 file for the bundled
// cloudflared container, and publishes the two hostnames through it.
func (s *Server) handleCFCreateTunnel(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Name string `json:"name"`
		confirm
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	if req.Name == "" {
		req.Name = "raynodes"
	}
	if !cfNameRE.MatchString(req.Name) {
		writeErr(w, 400, "invalid tunnel name")
		return
	}
	c, acct, err := s.cfClient()
	if err != nil || acct == "" {
		writeErr(w, 400, "connect Cloudflare first")
		return
	}
	if _, _, err := s.cfHosts(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx := r.Context()
	t, err := c.CreateTunnel(ctx, acct, req.Name)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	_ = s.Store.AddCFManaged(&store.CFManaged{Kind: "tunnel", AccountID: acct, TunnelID: t.ID, Hostname: req.Name})
	tok, err := c.TunnelToken(ctx, acct, t.ID)
	if err == nil {
		dir := filepath.Join(s.cfg.DataDir, "cloudflared")
		if err = os.MkdirAll(dir, 0o700); err == nil {
			err = identity.WriteFileAtomic(filepath.Join(dir, "token"), []byte(tok), 0o600)
		}
	}
	tok = ""
	if err != nil {
		s.audit(rc.user.Username, "cloudflare.tunnel_create", t.ID, "failure", err.Error(), rc.ip)
		writeErr(w, 500, "tunnel created but its token could not be stored: "+err.Error())
		return
	}
	s.audit(rc.user.Username, "cloudflare.tunnel_create", t.ID, "success", "name="+req.Name, rc.ip)
	if err := s.cfApply(ctx, c, acct, t.ID, "http://raynodes-controller:8443", rc); err != nil {
		writeErr(w, 409, "tunnel created, but publishing failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "tunnel_id": t.ID})
}

// handleCFCheck tests the public hostnames end to end through Cloudflare.
func (s *Server) handleCFCheck(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	dash, agent, err := s.cfHosts()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cl := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res := map[string]string{}
	for _, h := range []string{dash, agent} {
		resp, err := cl.Get("https://" + h + "/api/health")
		switch {
		case err != nil:
			res[h] = "unreachable: " + err.Error()
		case resp.StatusCode == 200:
			res[h] = "ok"
		default:
			res[h] = fmt.Sprintf("HTTP %d (Cloudflare Access or another app may be answering)", resp.StatusCode)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
	writeJSON(w, 200, res)
}
