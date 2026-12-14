// Package probe runs synthetic checks (HTTP, keyword, JSON, TCP, DNS, ping,
// WebSocket and database handshakes). It is shared by the controller and the
// node agent. Every outbound connection passes a Guard that sees the actual
// IP being dialled (after DNS resolution), which defeats DNS rebinding.
package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/raynodes/raynodes/redact"
)

// Spec describes one check. Kind-specific fields are ignored by other kinds.
type Spec struct {
	Kind         string `json:"kind"` // http keyword json tcp dns ping websocket db
	Target       string `json:"target"`
	TimeoutSec   int    `json:"timeout_sec"`
	ExpectStatus int    `json:"expect_status,omitempty"`
	Keyword      string `json:"keyword,omitempty"`
	// json
	JSONPath   string `json:"json_path,omitempty"`
	JSONExpect string `json:"json_expect,omitempty"`
	// dns
	DNSType   string `json:"dns_type,omitempty"`   // A AAAA CNAME MX TXT NS
	DNSServer string `json:"dns_server,omitempty"` // host:port; empty = system resolver
	DNSExpect string `json:"dns_expect,omitempty"` // substring one answer must contain
	// ping
	Count      int     `json:"count,omitempty"`        // echoes (default 5, max 20)
	MaxLossPct float64 `json:"max_loss_pct,omitempty"` // down above this (default 50)
	// db: redis | postgres | mysql (protocol handshake only, no credentials)
	DBKind string `json:"db_kind,omitempty"`
	// metrics (app integration): names to read, optional condition, and
	// credentials supplied per run by the controller.
	Metrics    []string    `json:"metrics,omitempty"`
	MetricRule string      `json:"metric_rule,omitempty"`
	Auth       *Credential `json:"auth,omitempty"`
}

type Result struct {
	Up       bool               `json:"up"`
	Ms       int64              `json:"ms"`
	Detail   string             `json:"detail"`
	CertDays *int               `json:"cert_days,omitempty"`
	LossPct  *float64           `json:"loss,omitempty"`
	JitterMs *float64           `json:"jitter,omitempty"`
	Metrics  map[string]float64 `json:"metrics,omitempty"`
}

// Guard approves or refuses a destination IP.
type Guard func(ip net.IP) error

var ErrBlocked = errors.New("destination not allowed")

// ControllerGuard blocks addresses a controller must never be steered to:
// loopback, link-local (incl. cloud metadata 169.254.169.254), unspecified,
// multicast. Private LAN ranges are allowed (home-lab monitoring).
func ControllerGuard(ip net.IP) error {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: %s is a loopback, link-local or metadata address", ErrBlocked, ip)
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 0 {
		return fmt.Errorf("%w: %s", ErrBlocked, ip)
	}
	if strings.EqualFold(ip.String(), "fd00:ec2::254") {
		return fmt.Errorf("%w: cloud metadata address", ErrBlocked)
	}
	return nil
}

// AllowList returns a guard that admits only IPs inside the given CIDRs.
func AllowList(cidrs []string) (Guard, error) {
	var nets []*net.IPNet
	for _, c := range cidrs {
		if !strings.Contains(c, "/") {
			if ip := net.ParseIP(c); ip != nil {
				if ip.To4() != nil {
					c += "/32"
				} else {
					c += "/128"
				}
			}
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid range %q", c)
		}
		nets = append(nets, n)
	}
	return func(ip net.IP) error {
		for _, n := range nets {
			if n.Contains(ip) {
				return nil
			}
		}
		return fmt.Errorf("%w: %s is outside this node's allowed probe ranges", ErrBlocked, ip)
	}, nil
}

func guardedDialer(g Guard) *net.Dialer {
	return &net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return ErrBlocked
		}
		return g(ip)
	}}
}

var hostPortRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$|^\[[0-9a-fA-F:]+\]:[0-9]{1,5}$`)
var hostRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$|^[0-9a-fA-F:]{2,39}$`)

// Validate normalises defaults and rejects malformed specs.
func (s *Spec) Validate() error {
	if s.TimeoutSec == 0 {
		s.TimeoutSec = 10
	}
	if s.TimeoutSec < 1 || s.TimeoutSec > 60 {
		return errors.New("timeout must be 1-60 s")
	}
	if s.ExpectStatus != 0 && (s.ExpectStatus < 100 || s.ExpectStatus > 599) {
		return errors.New("invalid expected status")
	}
	httpURL := func(schemes ...string) error {
		u, err := url.Parse(s.Target)
		if err != nil || u.Host == "" || u.User != nil {
			return errors.New("target must be a URL without credentials")
		}
		for _, sc := range schemes {
			if u.Scheme == sc {
				return nil
			}
		}
		return fmt.Errorf("URL scheme must be %s", strings.Join(schemes, " or "))
	}
	hostPort := func() error {
		if !hostPortRE.MatchString(s.Target) {
			return errors.New("target must be host:port")
		}
		if p, _ := strconv.Atoi(s.Target[strings.LastIndex(s.Target, ":")+1:]); p < 1 || p > 65535 {
			return errors.New("invalid port")
		}
		return nil
	}
	switch s.Kind {
	case "http":
		return httpURL("http", "https")
	case "keyword":
		if s.Keyword == "" || len(s.Keyword) > 200 {
			return errors.New("keyword required (max 200 chars)")
		}
		return httpURL("http", "https")
	case "json":
		if s.JSONPath == "" || len(s.JSONPath) > 200 || len(s.JSONExpect) > 200 {
			return errors.New("JSON path required (max 200 chars)")
		}
		return httpURL("http", "https")
	case "websocket":
		return httpURL("ws", "wss")
	case "metrics":
		return s.validateMetrics()
	case "tcp":
		return hostPort()
	case "db":
		if s.DBKind != "redis" && s.DBKind != "postgres" && s.DBKind != "mysql" {
			return errors.New("database type must be redis, postgres or mysql")
		}
		return hostPort()
	case "ping":
		if !hostRE.MatchString(s.Target) {
			return errors.New("target must be a host name or IP address")
		}
		if s.Count == 0 {
			s.Count = 5
		}
		if s.MaxLossPct == 0 {
			s.MaxLossPct = 50
		}
		if s.Count < 1 || s.Count > 20 || s.MaxLossPct < 0 || s.MaxLossPct > 100 {
			return errors.New("count 1-20, max loss 0-100%")
		}
		if s.TimeoutSec < s.Count/2+1 {
			s.TimeoutSec = s.Count/2 + 1
		}
	case "dns":
		if !hostRE.MatchString(s.Target) {
			return errors.New("target must be a domain name")
		}
		if s.DNSType == "" {
			s.DNSType = "A"
		}
		switch s.DNSType {
		case "A", "AAAA", "CNAME", "MX", "TXT", "NS":
		default:
			return errors.New("record type must be A, AAAA, CNAME, MX, TXT or NS")
		}
		if s.DNSServer != "" && !hostPortRE.MatchString(s.DNSServer) {
			if hostRE.MatchString(s.DNSServer) {
				s.DNSServer = net.JoinHostPort(s.DNSServer, "53")
			} else {
				return errors.New("DNS server must be host or host:port")
			}
		}
		if len(s.DNSExpect) > 200 {
			return errors.New("expected value too long")
		}
	default:
		return errors.New("unknown monitor type")
	}
	return nil
}

// Run executes the check. It never follows more than 5 redirects and reads
// at most 1 MiB of any response.
func Run(ctx context.Context, s Spec, g Guard) Result {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.TimeoutSec)*time.Second)
	defer cancel()
	var r Result
	switch s.Kind {
	case "http", "keyword", "json":
		r = runHTTP(ctx, s, g)
	case "tcp":
		r = runTCP(ctx, s, g)
	case "db":
		r = runDB(ctx, s, g)
	case "dns":
		r = runDNS(ctx, s, g)
	case "ping":
		r = runPing(ctx, s, g)
	case "websocket":
		r = runWS(ctx, s, g)
	case "metrics":
		r = runMetrics(ctx, s, g)
	default:
		r = Result{Detail: "unknown monitor type"}
	}
	if r.Ms == 0 && s.Kind != "ping" { // ping with no replies has no latency
		r.Ms = time.Since(start).Milliseconds()
	}
	r.Detail = redact.Truncate(redact.String(r.Detail), 200)
	return r
}

func short(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, ErrBlocked):
		var oe *net.OpError
		if errors.As(err, &oe) && oe.Err != nil {
			return oe.Err.Error()
		}
	}
	return err.Error()
}

func httpClient(g Guard) *http.Client {
	d := guardedDialer(g)
	return &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, Proxy: nil},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

func runHTTP(ctx context.Context, s Spec, g Guard) Result {
	var r Result
	req, err := http.NewRequestWithContext(ctx, "GET", s.Target, nil)
	if err != nil {
		return Result{Detail: "bad URL"}
	}
	req.Header.Set("User-Agent", "RayNodes-Uptime/1")
	if s.Kind == "json" {
		req.Header.Set("Accept", "application/json")
	}
	start := time.Now()
	resp, err := httpClient(g).Do(req)
	if err != nil {
		return Result{Detail: short(err)}
	}
	defer resp.Body.Close()
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		d := int(time.Until(resp.TLS.PeerCertificates[0].NotAfter).Hours() / 24)
		r.CertDays = &d
	}
	ok := resp.StatusCode < 400
	if s.ExpectStatus != 0 {
		ok = resp.StatusCode == s.ExpectStatus
	}
	r.Detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
	if !ok {
		return r
	}
	switch s.Kind {
	case "keyword":
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if !strings.Contains(string(body), s.Keyword) {
			r.Detail += ", keyword not found"
			return r
		}
	case "json":
		var v any
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil {
			r.Detail += ", response is not JSON"
			return r
		}
		got, found := JSONPath(v, s.JSONPath)
		if !found {
			r.Detail += ", " + s.JSONPath + " not present"
			return r
		}
		if s.JSONExpect != "" && got != s.JSONExpect {
			r.Detail += fmt.Sprintf(", %s = %q (expected %q)", s.JSONPath, redact.Truncate(got, 60), s.JSONExpect)
			return r
		}
		r.Detail += fmt.Sprintf(", %s = %q", s.JSONPath, redact.Truncate(got, 60))
	}
	r.Up, r.Ms = true, time.Since(start).Milliseconds()
	return r
}

// JSONPath resolves "a.b.0.c" in decoded JSON and returns the value as text.
func JSONPath(v any, path string) (string, bool) {
	for _, part := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[part]; !ok {
				return "", false
			}
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(x) {
				return "", false
			}
			v = x[i]
		default:
			return "", false
		}
	}
	switch x := v.(type) {
	case string:
		return x, true
	case nil:
		return "null", true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	}
	b, _ := json.Marshal(v)
	return string(b), true
}

func runTCP(ctx context.Context, s Spec, g Guard) Result {
	start := time.Now()
	c, err := guardedDialer(g).DialContext(ctx, "tcp", s.Target)
	if err != nil {
		return Result{Detail: short(err)}
	}
	c.Close()
	return Result{Up: true, Ms: time.Since(start).Milliseconds(), Detail: "connected"}
}

// runDB checks that a database answers its protocol handshake. No
// credentials are sent or stored.
func runDB(ctx context.Context, s Spec, g Guard) Result {
	start := time.Now()
	c, err := guardedDialer(g).DialContext(ctx, "tcp", s.Target)
	if err != nil {
		return Result{Detail: short(err)}
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	buf := make([]byte, 512)
	up := func(d string) Result { return Result{Up: true, Ms: time.Since(start).Milliseconds(), Detail: d} }
	switch s.DBKind {
	case "redis":
		if _, err := c.Write([]byte("PING\r\n")); err != nil {
			return Result{Detail: short(err)}
		}
		n, err := c.Read(buf)
		if err != nil {
			return Result{Detail: short(err)}
		}
		line := strings.TrimSpace(string(buf[:n]))
		switch {
		case strings.HasPrefix(line, "+PONG"):
			return up("Redis answered PONG")
		case strings.HasPrefix(line, "-NOAUTH"), strings.HasPrefix(line, "-AUTH"):
			return up("Redis is up (authentication required)")
		}
		return Result{Detail: "unexpected Redis reply"}
	case "postgres":
		// SSLRequest: length 8, code 80877103. The server answers 'S' or 'N'.
		if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
			return Result{Detail: short(err)}
		}
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return Result{Detail: short(err)}
		}
		switch buf[0] {
		case 'S':
			return up("PostgreSQL is up (TLS available)")
		case 'N':
			return up("PostgreSQL is up (no TLS)")
		}
		return Result{Detail: "not a PostgreSQL server"}
	case "mysql":
		// The server speaks first: 4-byte header, protocol version 10, version string.
		if _, err := io.ReadFull(c, buf[:5]); err != nil {
			return Result{Detail: short(err)}
		}
		if buf[4] == 0xff {
			return Result{Detail: "MySQL refused the connection"}
		}
		if buf[4] != 10 {
			return Result{Detail: "not a MySQL/MariaDB server"}
		}
		n, _ := c.Read(buf)
		ver := string(buf[:n])
		if i := strings.IndexByte(ver, 0); i >= 0 {
			ver = ver[:i]
		}
		return up("MySQL/MariaDB " + redact.Truncate(ver, 40))
	}
	return Result{Detail: "unknown database type"}
}

func runDNS(ctx context.Context, s Spec, g Guard) Result {
	start := time.Now()
	res := &net.Resolver{PreferGo: true}
	if s.DNSServer != "" {
		d := guardedDialer(g)
		res.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, s.DNSServer)
		}
	}
	var answers []string
	var err error
	switch s.DNSType {
	case "A", "AAAA":
		var ips []net.IP
		ips, err = res.LookupIP(ctx, map[string]string{"A": "ip4", "AAAA": "ip6"}[s.DNSType], s.Target)
		for _, ip := range ips {
			answers = append(answers, ip.String())
		}
	case "CNAME":
		var c string
		c, err = res.LookupCNAME(ctx, s.Target)
		answers = []string{c}
	case "MX":
		var mx []*net.MX
		mx, err = res.LookupMX(ctx, s.Target)
		for _, m := range mx {
			answers = append(answers, fmt.Sprintf("%d %s", m.Pref, m.Host))
		}
	case "TXT":
		answers, err = res.LookupTXT(ctx, s.Target)
	case "NS":
		var ns []*net.NS
		ns, err = res.LookupNS(ctx, s.Target)
		for _, n := range ns {
			answers = append(answers, n.Host)
		}
	}
	ms := time.Since(start).Milliseconds()
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return Result{Ms: ms, Detail: "no " + s.DNSType + " record"}
		}
		return Result{Ms: ms, Detail: short(err)}
	}
	if len(answers) == 0 {
		return Result{Ms: ms, Detail: "empty answer"}
	}
	summary := strings.Join(answers, ", ")
	if s.DNSExpect != "" {
		for _, a := range answers {
			if strings.Contains(strings.ToLower(a), strings.ToLower(s.DNSExpect)) {
				return Result{Up: true, Ms: ms, Detail: summary}
			}
		}
		return Result{Ms: ms, Detail: "answer " + redact.Truncate(summary, 100) + " does not contain " + s.DNSExpect}
	}
	return Result{Up: true, Ms: ms, Detail: summary}
}

func runWS(ctx context.Context, s Spec, g Guard) Result {
	start := time.Now()
	c, resp, err := websocket.Dial(ctx, s.Target, &websocket.DialOptions{HTTPClient: httpClient(g), HTTPHeader: http.Header{"User-Agent": {"RayNodes-Uptime/1"}}})
	if err != nil {
		if resp != nil {
			return Result{Detail: fmt.Sprintf("upgrade refused: HTTP %d", resp.StatusCode)}
		}
		return Result{Detail: short(err)}
	}
	ms := time.Since(start).Milliseconds()
	c.Close(websocket.StatusNormalClosure, "")
	return Result{Up: true, Ms: ms, Detail: "WebSocket handshake OK"}
}

// resolveGuarded resolves a host and returns the first address the guard admits.
func resolveGuarded(ctx context.Context, host string, g Guard) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, g(ip)
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var last error
	for _, ip := range ips {
		if last = g(ip); last == nil {
			return ip, nil
		}
	}
	return nil, last
}
