// Package vulns matches installed packages against the OSV.dev database
// (https://osv.dev), which aggregates the Debian, Ubuntu and Alpine
// security trackers. Only package names, versions and the distribution
// release are sent; no hostnames or other device data.
package vulns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const DefaultBase = "https://api.osv.dev"

type Client struct {
	Base string
	HTTP *http.Client
}

func New(base string) *Client {
	if base == "" {
		base = DefaultBase
	}
	return &Client{Base: strings.TrimRight(base, "/"), HTTP: &http.Client{Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}}
}

// Ecosystem maps os-release values to an OSV ecosystem ("" = unsupported).
func Ecosystem(id, version, pretty string) string {
	id, version = strings.ToLower(id), strings.TrimSpace(version)
	if !regexp.MustCompile(`^[0-9][0-9.]{0,15}$`).MatchString(version) {
		return ""
	}
	switch id {
	case "debian":
		major, _, _ := strings.Cut(version, ".")
		return "Debian:" + major
	case "ubuntu":
		if strings.Contains(pretty, "LTS") {
			return "Ubuntu:" + version + ":LTS"
		}
		return "Ubuntu:" + version
	case "alpine":
		p := strings.Split(version, ".")
		if len(p) < 2 {
			return ""
		}
		return "Alpine:v" + p[0] + "." + p[1]
	}
	return ""
}

type Query struct{ Name, Version string }

var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,127}$`)

// ValidPkg rejects names and versions that can't be real packages
// (node-supplied data is untrusted).
func ValidPkg(name, version string) bool {
	return safeName.MatchString(name) && safeName.MatchString(version)
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", c.Base+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	req.Header.Set("User-Agent", "raynodes-controller")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("OSV request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("OSV answered %d", resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

// QueryBatch returns the vulnerability IDs affecting each query, in order.
func (c *Client) QueryBatch(ctx context.Context, eco string, qs []Query) ([][]string, error) {
	out := make([][]string, len(qs))
	for start := 0; start < len(qs); start += 500 {
		end := min(start+500, len(qs))
		type q struct {
			Version   string            `json:"version"`
			Package   map[string]string `json:"package"`
			PageToken string            `json:"page_token,omitempty"`
		}
		var body struct {
			Queries []q `json:"queries"`
		}
		for _, x := range qs[start:end] {
			body.Queries = append(body.Queries, q{Version: x.Version, Package: map[string]string{"name": x.Name, "ecosystem": eco}})
		}
		for page := 0; len(body.Queries) > 0 && page < 10; page++ {
			var res struct {
				Results []struct {
					Vulns []struct {
						ID string `json:"id"`
					} `json:"vulns"`
					NextPageToken string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := c.post(ctx, "/v1/querybatch", body, &res); err != nil {
				return nil, err
			}
			if len(res.Results) != len(body.Queries) {
				return nil, errors.New("OSV returned a different number of results")
			}
			var next []q
			for i, r := range res.Results {
				idx := start + i
				if page > 0 {
					idx = indexOf(qs, start, end, body.Queries[i].Package["name"], body.Queries[i].Version)
				}
				for _, v := range r.Vulns {
					if validID(v.ID) {
						out[idx] = append(out[idx], v.ID)
					}
				}
				if r.NextPageToken != "" {
					nq := body.Queries[i]
					nq.PageToken = r.NextPageToken
					next = append(next, nq)
				}
			}
			body.Queries = next
		}
	}
	return out, nil
}

func indexOf(qs []Query, start, end int, name, version string) int {
	for i := start; i < end; i++ {
		if qs[i].Name == name && qs[i].Version == version {
			return i
		}
	}
	return start
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$`)

func validID(id string) bool { return idRE.MatchString(id) }

// Vuln is the part of an OSV record RayNodes uses.
type Vuln struct {
	ID       string   `json:"id"`
	Modified string   `json:"modified"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	} `json:"affected"`
}

func (c *Client) Get(ctx context.Context, id string) (*Vuln, error) {
	if !validID(id) {
		return nil, errors.New("invalid vulnerability id")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", c.Base+"/v1/vulns/"+url.PathEscape(id), nil)
	var v Vuln
	if err := c.do(req, &v); err != nil {
		return nil, err
	}
	if v.ID != id {
		return nil, errors.New("OSV returned a different record")
	}
	return &v, nil
}

// CVEs lists the CVE identifiers the record refers to.
func (v *Vuln) CVEs() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, a := range append(append([]string{}, v.Aliases...), v.Upstream...) {
		if strings.HasPrefix(a, "CVE-") && !seen[a] && validID(a) {
			seen[a] = true
			out = append(out, a)
		}
	}
	if strings.HasPrefix(v.ID, "CVE-") && !seen[v.ID] {
		out = append(out, v.ID)
	}
	return out
}

// Fixed returns the version that fixes the vulnerability for a package in
// an ecosystem ("" when no fix is published).
func (v *Vuln) Fixed(eco, name string) string {
	fixed := ""
	for _, a := range v.Affected {
		if a.Package.Ecosystem != eco || a.Package.Name != name {
			continue
		}
		for _, r := range a.Ranges {
			for _, ev := range r.Events {
				if f := ev["fixed"]; f != "" {
					fixed = f
				}
			}
		}
	}
	if len(fixed) > 128 {
		return ""
	}
	return fixed
}

// Rate returns a severity level (critical, high, medium, low, unknown) and
// a CVSS base score when one is available. A distribution's own rating
// (Ubuntu priority) wins over the generic CVSS score, because it reflects
// how the package is built and used there.
func (v *Vuln) Rate() (string, float64) {
	score := 0.0
	distro := ""
	for _, s := range v.Severity {
		switch s.Type {
		case "CVSS_V3":
			if sc, err := CVSS3(s.Score); err == nil && sc > score {
				score = sc
			}
		case "Ubuntu":
			distro = strings.ToLower(s.Score)
		}
	}
	switch distro {
	case "critical", "high", "medium", "low":
		return distro, score
	case "negligible":
		return "low", score
	}
	return Level(score), score
}

func Level(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "unknown"
}

// CVSS3 computes a CVSS v3.0/v3.1 base score from a vector string, using
// the formula in the FIRST specification (section 7.1).
func CVSS3(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, errors.New("not a CVSS v3 vector")
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return 0, errors.New("malformed vector")
		}
		m[k] = v
	}
	w := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	get := func(k string) (float64, error) {
		x, ok := w[k][m[k]]
		if !ok {
			return 0, fmt.Errorf("missing or invalid %s", k)
		}
		return x, nil
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, errors.New("missing or invalid S")
	}
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = map[bool]float64{false: 0.62, true: 0.68}[scope == "C"]
	case "H":
		pr = map[bool]float64{false: 0.27, true: 0.5}[scope == "C"]
	default:
		return 0, errors.New("missing or invalid PR")
	}
	var vals [6]float64
	for i, k := range []string{"AV", "AC", "UI", "C", "I", "A"} {
		x, err := get(k)
		if err != nil {
			return 0, err
		}
		vals[i] = x
	}
	iss := 1 - (1-vals[3])*(1-vals[4])*(1-vals[5])
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * vals[0] * vals[1] * pr * vals[2]
	if impact <= 0 {
		return 0, nil
	}
	if scope == "U" {
		return roundup(math.Min(impact+expl, 10)), nil
	}
	return roundup(math.Min(1.08*(impact+expl), 10)), nil
}

// roundup is the CVSS v3.1 Roundup function (Appendix A).
func roundup(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

func FormatScore(s float64) string { return strconv.FormatFloat(s, 'f', 1, 64) }
