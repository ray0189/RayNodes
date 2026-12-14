package probe

// The "metrics" check is the app-integration probe: it scrapes a
// Prometheus/OpenMetrics text endpoint (exposed by nginx, Postgres, Redis,
// Traefik, Caddy and most other exporters), optionally with a bearer token or
// basic-auth credentials, and returns the selected series. Each selected name
// is summed across its label sets, so cardinality stays fixed at the number
// of names (at most 20).

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	MaxMetricNames = 20
	maxScrapeBytes = 8 << 20
)

var (
	metricNameRE = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]{0,127}$`)
	metricRuleRE = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]{0,127})\s*(<=|>=|==|!=|<|>)\s*(-?[0-9.]+(?:[eE][-+]?[0-9]+)?)$`)
)

// Credential is supplied by the controller for one run; it is never stored
// on the device and never logged.
type Credential struct {
	Bearer   string `json:"bearer,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (c *Credential) empty() bool {
	return c == nil || (c.Bearer == "" && c.Username == "" && c.Password == "")
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *Spec) validateMetrics() error {
	u, err := url.Parse(s.Target)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("target must be an http(s) URL without credentials in it")
	}
	// Fail closed: credentials are never sent in clear text over a network.
	if !s.Auth.empty() && u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return errors.New("credentials require an https URL (or a loopback address)")
	}
	if len(s.Metrics) == 0 || len(s.Metrics) > MaxMetricNames {
		return fmt.Errorf("choose 1-%d metric names", MaxMetricNames)
	}
	for _, m := range s.Metrics {
		if !metricNameRE.MatchString(m) {
			return fmt.Errorf("invalid metric name %q", m)
		}
	}
	if s.MetricRule != "" {
		m := metricRuleRE.FindStringSubmatch(strings.TrimSpace(s.MetricRule))
		if m == nil {
			return errors.New(`condition must look like "name < 100"`)
		}
		found := false
		for _, n := range s.Metrics {
			found = found || n == m[1]
		}
		if !found {
			return errors.New("the condition's metric must be one of the selected metrics")
		}
	}
	if a := s.Auth; a != nil && (len(a.Bearer) > 4096 || len(a.Username) > 256 || len(a.Password) > 1024 || strings.ContainsAny(a.Bearer+a.Username, "\r\n")) {
		return errors.New("invalid credentials")
	}
	return nil
}

// ParseMetrics sums the wanted names across label sets from exposition text.
func ParseMetrics(r io.Reader, want []string) (map[string]float64, error) {
	w := map[string]bool{}
	for _, n := range want {
		w[n] = true
	}
	out := map[string]float64{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		end := strings.IndexAny(line, "{ ")
		if end <= 0 {
			continue
		}
		name := line[:end]
		if !w[name] {
			continue
		}
		rest := line[end:]
		if rest[0] == '{' {
			// skip the label block, honouring quoted values
			inQ, esc, i := false, false, 1
			for ; i < len(rest); i++ {
				c := rest[i]
				if esc {
					esc = false
				} else if c == '\\' {
					esc = true
				} else if c == '"' {
					inQ = !inQ
				} else if c == '}' && !inQ {
					break
				}
			}
			if i >= len(rest) {
				continue
			}
			rest = rest[i+1:]
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		out[name] += v
	}
	return out, sc.Err()
}

func evalRule(rule string, vals map[string]float64) (bool, string) {
	m := metricRuleRE.FindStringSubmatch(strings.TrimSpace(rule))
	if m == nil {
		return false, "invalid condition"
	}
	v, ok := vals[m[1]]
	if !ok {
		return false, m[1] + " not present"
	}
	lim, _ := strconv.ParseFloat(m[3], 64)
	var pass bool
	switch m[2] {
	case "<":
		pass = v < lim
	case "<=":
		pass = v <= lim
	case ">":
		pass = v > lim
	case ">=":
		pass = v >= lim
	case "==":
		pass = v == lim
	case "!=":
		pass = v != lim
	}
	return pass, fmt.Sprintf("%s = %s", m[1], strconv.FormatFloat(v, 'g', 6, 64))
}

func runMetrics(ctx context.Context, s Spec, g Guard) Result {
	req, err := http.NewRequestWithContext(ctx, "GET", s.Target, nil)
	if err != nil {
		return Result{Detail: "bad URL"}
	}
	req.Header.Set("User-Agent", "RayNodes-Integration/1")
	req.Header.Set("Accept", "text/plain;version=0.0.4, application/openmetrics-text;q=0.9")
	c := httpClient(g)
	if a := s.Auth; !a.empty() {
		if a.Bearer != "" {
			req.Header.Set("Authorization", "Bearer "+a.Bearer)
		} else {
			req.SetBasicAuth(a.Username, a.Password)
		}
		// Never carry credentials to another location.
		c.CheckRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("redirect refused (credentials attached)")
		}
	}
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return Result{Detail: short(err)}
	}
	defer resp.Body.Close()
	r := Result{Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		d := int(time.Until(resp.TLS.PeerCertificates[0].NotAfter).Hours() / 24)
		r.CertDays = &d
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		r.Detail += ", credentials rejected"
		return r
	}
	if resp.StatusCode >= 400 {
		return r
	}
	vals, err := ParseMetrics(io.LimitReader(resp.Body, maxScrapeBytes), s.Metrics)
	if err != nil {
		r.Detail += ", unreadable metrics"
		return r
	}
	r.Metrics = vals
	if len(vals) == 0 {
		r.Detail += ", none of the selected metrics are present"
		return r
	}
	if s.MetricRule != "" {
		ok, d := evalRule(s.MetricRule, vals)
		r.Detail += ", " + d
		if !ok {
			r.Detail += " (condition " + s.MetricRule + " not met)"
			return r
		}
	} else {
		r.Detail += fmt.Sprintf(", %d of %d metrics", len(vals), len(s.Metrics))
	}
	r.Up, r.Ms = true, time.Since(start).Milliseconds()
	return r
}
