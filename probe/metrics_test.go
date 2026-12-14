package probe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const expo = `# HELP nginx_connections_active Active connections
# TYPE nginx_connections_active gauge
nginx_connections_active 12
http_requests_total{code="200",path="/a}b"} 100
http_requests_total{code="500"} 7
http_requests_total{code="404"} NaN
other_metric 5
`

func TestParseMetrics(t *testing.T) {
	v, err := ParseMetrics(strings.NewReader(expo), []string{"nginx_connections_active", "http_requests_total", "missing"})
	if err != nil || v["nginx_connections_active"] != 12 || v["http_requests_total"] != 107 || len(v) != 2 {
		t.Fatalf("%v %v", v, err)
	}
}

func TestMetricsValidation(t *testing.T) {
	auth := &Credential{Bearer: "secret"}
	for _, c := range []struct {
		s  Spec
		ok bool
	}{
		{Spec{Kind: "metrics", Target: "https://app.example/metrics", Metrics: []string{"up"}, Auth: auth}, true},
		{Spec{Kind: "metrics", Target: "http://127.0.0.1:9100/metrics", Metrics: []string{"up"}, Auth: auth}, true},
		{Spec{Kind: "metrics", Target: "http://10.0.0.5:9100/metrics", Metrics: []string{"up"}, Auth: auth}, false},
		{Spec{Kind: "metrics", Target: "http://10.0.0.5:9100/metrics", Metrics: []string{"up"}}, true},
		{Spec{Kind: "metrics", Target: "https://u:p@app.example/m", Metrics: []string{"up"}}, false},
		{Spec{Kind: "metrics", Target: "https://app.example/m", Metrics: []string{"bad name"}}, false},
		{Spec{Kind: "metrics", Target: "https://app.example/m", Metrics: []string{"a"}, MetricRule: "b < 3"}, false},
		{Spec{Kind: "metrics", Target: "https://app.example/m", Metrics: []string{"a"}, MetricRule: "a < 3"}, true},
		{Spec{Kind: "metrics", Target: "https://app.example/m", Metrics: []string{"a"}, Auth: &Credential{Bearer: "x\r\nHost: y"}}, false},
	} {
		if err := c.s.Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.s, err)
		}
	}
}

func TestRunMetricsAuthAndRedirect(t *testing.T) {
	var sawAuth []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = append(sawAuth, "other:"+r.Header.Get("Authorization"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, other.URL, 302)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(expo))
	}))
	defer srv.Close()
	sp := Spec{Kind: "metrics", Target: srv.URL + "/metrics", Metrics: []string{"nginx_connections_active"}, MetricRule: "nginx_connections_active < 50", TimeoutSec: 5}
	if r := Run(context.Background(), sp, allowAllT); r.Up || !strings.Contains(r.Detail, "credentials rejected") {
		t.Fatalf("no auth: %+v", r)
	}
	sp.Auth = &Credential{Bearer: "tok"}
	r := Run(context.Background(), sp, allowAllT)
	if !r.Up || r.Metrics["nginx_connections_active"] != 12 || strings.Contains(r.Detail, "tok") {
		t.Fatalf("auth: %+v", r)
	}
	sp.MetricRule = "nginx_connections_active > 50"
	if r := Run(context.Background(), sp, allowAllT); r.Up || !strings.Contains(r.Detail, "not met") {
		t.Fatalf("rule: %+v", r)
	}
	sp.MetricRule, sp.Target = "", srv.URL+"/redir"
	if r := Run(context.Background(), sp, allowAllT); r.Up || len(sawAuth) != 0 {
		t.Fatalf("redirect followed with credentials: %+v %v", r, sawAuth)
	}
}
func allowAllT(ip net.IP) error { return nil }
