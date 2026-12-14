package server

// Prometheus export: GET /api/metrics/prometheus in the text exposition
// format. It is off until an admin creates a scrape token, and every request
// must carry it as "Authorization: Bearer <token>". Only a SHA-256 hash of
// the token is stored. The token grants this one read-only endpoint and
// nothing else; it is not a session and cannot call any other API.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/tsdb"
)

const (
	scrapePrefix   = "rn_scrape_"
	scrapeCacheTTL = 10 * time.Second
	settingScrape  = "metrics_scrape_hash"
)

type promCache struct {
	mu   sync.Mutex
	at   time.Time
	body []byte
}

func scrapeHash(tok string) string {
	h := sha256.Sum256([]byte("raynodes-scrape:" + tok))
	return hex.EncodeToString(h[:])
}

func (s *Server) scrapeAuthorized(r *http.Request) bool {
	want := s.Store.Setting(settingScrape, "")
	if want == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || !strings.HasPrefix(tok, scrapePrefix) || len(tok) > 128 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(scrapeHash(tok)), []byte(want)) == 1
}

func (s *Server) handlePrometheus(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if s.lookupLim.Blocked("scrape:" + ip) {
		writeErr(w, 429, "too many attempts")
		return
	}
	if !s.scrapeAuthorized(r) {
		s.lookupLim.Hit("scrape:" + ip)
		w.Header().Set("WWW-Authenticate", `Bearer realm="raynodes-metrics"`)
		writeErr(w, 401, "unauthorized")
		return
	}
	c := &s.prom
	c.mu.Lock()
	if time.Since(c.at) > scrapeCacheTTL || c.body == nil {
		c.body = s.renderPrometheus()
		c.at = time.Now()
	}
	body := c.body
	c.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body)
}

// Series families whose second key segment names an entity, exported as a label.
var entityFamilies = map[string]string{"fs": "mount", "disk": "device", "net": "interface", "temp": "sensor", "ctr": "container", "gpu": "gpu"}

var promNameRE = regexp.MustCompile(`[^a-zA-Z0-9_]`)

func promName(parts ...string) string {
	n := "raynodes_" + strings.Join(parts, "_")
	return promNameRE.ReplaceAllString(n, "_")
}

func promLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return strings.ReplaceAll(v, `"`, `\"`)
}

// promSeries maps a flattened series key to a metric name and extra labels.
func promSeries(key string) (name string, labels [][2]string) {
	p := strings.Split(key, ".")
	if lbl, ok := entityFamilies[p[0]]; ok && len(p) >= 2 {
		ent := p[1]
		if p[0] == "fs" {
			ent = "/" + strings.ReplaceAll(strings.TrimPrefix(ent, "_"), "_", "/")
			if ent == "/" || ent == "//" {
				ent = "/"
			}
		}
		labels = append(labels, [2]string{lbl, ent})
		if len(p) == 2 {
			return promName(p[0]), labels
		}
		return promName(append([]string{p[0]}, p[2:]...)...), labels
	}
	if len(p) == 3 && p[0] == "cpu" && p[1] == "core" {
		return promName("cpu_core"), [][2]string{{"core", p[2]}}
	}
	return promName(p...), nil
}

func (s *Server) renderPrometheus() []byte {
	type row struct {
		labels string
		v      float64
	}
	fams := map[string][]row{}
	add := func(name, labels string, v float64) {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return
		}
		fams[name] = append(fams[name], row{labels, v})
	}
	help := map[string]string{
		"raynodes_node_up": "1 if the device is connected to the controller.", "raynodes_monitor_up": "1 if the monitor's last check succeeded.",
		"raynodes_monitor_latency_ms": "Latency of the monitor's last successful check.", "raynodes_alerts_open": "Number of open alerts.",
	}
	nodes, _ := s.Store.ListNodes()
	for _, n := range nodes {
		if n.Status != "active" {
			continue
		}
		base := fmt.Sprintf(`node="%s",hostname="%s"`, promLabel(n.ID), promLabel(n.Hostname))
		ac := s.hub.get(n.ID)
		up := 0.0
		if ac != nil {
			up = 1
		}
		add("raynodes_node_up", base, up)
		if ac == nil {
			continue
		}
		ac.mu.Lock()
		smp := ac.sample
		ac.mu.Unlock()
		if smp == nil {
			continue
		}
		for k, v := range tsdb.Flatten(smp) {
			name, extra := promSeries(k)
			l := base
			for _, e := range extra {
				l += fmt.Sprintf(`,%s="%s"`, e[0], promLabel(e[1]))
			}
			add(name, l, v)
		}
	}
	if ms, err := s.Store.Monitors(); err == nil {
		for _, m := range ms {
			if !m.Enabled {
				continue
			}
			l := fmt.Sprintf(`monitor="%s",kind="%s"`, promLabel(m.Name), promLabel(m.Kind))
			if r, err := s.Store.LastMonitorResult(m.ID); err == nil && r != nil {
				add("raynodes_monitor_up", l, map[bool]float64{true: 1, false: 0}[r.Up])
				if r.Up && m.Kind != "push" {
					add("raynodes_monitor_latency_ms", l, float64(r.Ms))
				}
			}
		}
	}
	if as, err := s.Store.Alerts(true, 10000); err == nil {
		add("raynodes_alerts_open", "", float64(len(as)))
	}
	names := make([]string, 0, len(fams))
	for k := range fams {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		h := help[name]
		if h == "" {
			h = "RayNodes device series " + strings.TrimPrefix(name, "raynodes_") + "."
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, h, name)
		rows := fams[name]
		sort.Slice(rows, func(i, j int) bool { return rows[i].labels < rows[j].labels })
		for _, r := range rows {
			if r.labels == "" {
				fmt.Fprintf(&b, "%s %g\n", name, r.v)
			} else {
				fmt.Fprintf(&b, "%s{%s} %g\n", name, r.labels, r.v)
			}
		}
	}
	return []byte(b.String())
}

// handleScrapeToken creates (or rotates) the scrape token, or disables export.
func (s *Server) handleScrapeToken(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		confirm
		Disable bool `json:"disable"`
	}
	if !decode(w, r, &req) || !s.reauth(w, rc, req.confirm) {
		return
	}
	if req.Disable {
		s.Store.SetSetting(settingScrape, "")
		s.audit(rc.user.Username, "metrics_export.disable", "", "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	tok := scrapePrefix + base64.RawURLEncoding.EncodeToString(b)
	s.Store.SetSetting(settingScrape, scrapeHash(tok))
	s.audit(rc.user.Username, "metrics_export.token", "", "success", "new scrape token", rc.ip)
	writeJSON(w, 200, map[string]string{"token": tok, "url": strings.TrimRight(s.cfg.PublicOrigin, "/") + "/api/metrics/prometheus"})
}

func (s *Server) handleScrapeStatus(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	writeJSON(w, 200, map[string]any{"enabled": s.Store.Setting(settingScrape, "") != "",
		"url": strings.TrimRight(s.cfg.PublicOrigin, "/") + "/api/metrics/prometheus"})
}
