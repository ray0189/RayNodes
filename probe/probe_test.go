package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/coder/websocket"
)

func allowAll(net.IP) error { return nil }

func run(t *testing.T, s Spec, g Guard) Result {
	t.Helper()
	if err := s.Validate(); err != nil {
		t.Fatalf("validate %+v: %v", s, err)
	}
	return Run(context.Background(), s, g)
}

func TestControllerGuard(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1", "fd00:ec2::254", "0.1.2.3"} {
		if ControllerGuard(net.ParseIP(ip)) == nil {
			t.Errorf("%s allowed", ip)
		}
	}
	for _, ip := range []string{"192.168.1.10", "10.0.0.5", "1.1.1.1", "2606:4700::1111"} {
		if ControllerGuard(net.ParseIP(ip)) != nil {
			t.Errorf("%s blocked", ip)
		}
	}
}

func TestAllowList(t *testing.T) {
	g, err := AllowList([]string{"10.0.0.0/8", "192.168.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	if g(net.ParseIP("10.2.3.4")) != nil || g(net.ParseIP("192.168.1.5")) != nil {
		t.Fatal("allowed address refused")
	}
	if g(net.ParseIP("192.168.1.6")) == nil || g(net.ParseIP("8.8.8.8")) == nil {
		t.Fatal("outside address allowed")
	}
	if _, err := AllowList([]string{"nonsense"}); err == nil {
		t.Fatal("bad range accepted")
	}
	none, _ := AllowList(nil)
	if none(net.ParseIP("10.0.0.1")) == nil {
		t.Fatal("empty list must allow nothing")
	}
}

func TestGuardSeesResolvedIPAndRedirects(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"status":"ok","items":[{"n":3}]}`)) }))
	defer ok.Close()
	// A name that resolves to a blocked address is refused (DNS rebinding defence).
	port := ok.URL[strings.LastIndex(ok.URL, ":"):]
	if r := run(t, Spec{Kind: "http", Target: "http://localhost" + port}, ControllerGuard); r.Up || !strings.Contains(r.Detail, "loopback") {
		t.Fatalf("loopback via DNS name: %+v", r)
	}
	// A redirect from an allowed address into a blocked one is refused.
	only4 := func(ip net.IP) error {
		if ip.To4() == nil {
			return ErrBlocked
		}
		return nil
	}
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	ln6.Close()
	redir := httptest.NewServer(http.RedirectHandler("http://"+ln6.Addr().String()+"/", http.StatusFound))
	defer redir.Close()
	if r := run(t, Spec{Kind: "http", Target: redir.URL}, only4); r.Up {
		t.Fatalf("redirect escaped the guard: %+v", r)
	}
	if r := run(t, Spec{Kind: "json", Target: ok.URL, JSONPath: "items.0.n", JSONExpect: "3"}, allowAll); !r.Up {
		t.Fatalf("json: %+v", r)
	}
	if r := run(t, Spec{Kind: "json", Target: ok.URL, JSONPath: "status", JSONExpect: "degraded"}, allowAll); r.Up || !strings.Contains(r.Detail, `expected "degraded"`) {
		t.Fatalf("json mismatch: %+v", r)
	}
	if r := run(t, Spec{Kind: "json", Target: ok.URL, JSONPath: "missing.x"}, allowAll); r.Up {
		t.Fatalf("json missing: %+v", r)
	}
}

func fakeServer(t *testing.T, handle func(net.Conn)) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return ln.Addr().String()
}

func TestDatabaseHandshakes(t *testing.T) {
	redis := fakeServer(t, func(c net.Conn) {
		b := make([]byte, 64)
		c.Read(b)
		c.Write([]byte("-NOAUTH Authentication required.\r\n"))
	})
	pg := fakeServer(t, func(c net.Conn) { b := make([]byte, 8); c.Read(b); c.Write([]byte("N")) })
	my := fakeServer(t, func(c net.Conn) { c.Write(append([]byte{30, 0, 0, 0, 10}, []byte("11.4.2-MariaDB\x00rest")...)) })
	http := fakeServer(t, func(c net.Conn) { c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) })
	for _, tc := range []struct {
		kind, addr string
		up         bool
		want       string
	}{{"redis", redis, true, "authentication required"}, {"postgres", pg, true, "no TLS"}, {"mysql", my, true, "11.4.2-MariaDB"},
		{"postgres", http, false, "not a PostgreSQL"}, {"mysql", http, false, "not a MySQL"}} {
		r := run(t, Spec{Kind: "db", DBKind: tc.kind, Target: tc.addr}, allowAll)
		if r.Up != tc.up || !strings.Contains(r.Detail, tc.want) {
			t.Errorf("%s: %+v", tc.kind, r)
		}
	}
	if r := run(t, Spec{Kind: "db", DBKind: "redis", Target: redis}, ControllerGuard); r.Up {
		t.Fatal("guard bypassed for db")
	}
}

func TestWebSocketAndDNS(t *testing.T) {
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err == nil {
			c.Close(websocket.StatusNormalClosure, "")
		}
	}))
	defer ws.Close()
	if r := run(t, Spec{Kind: "websocket", Target: "ws" + strings.TrimPrefix(ws.URL, "http")}, allowAll); !r.Up {
		t.Fatalf("ws: %+v", r)
	}
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	if r := run(t, Spec{Kind: "websocket", Target: "ws" + strings.TrimPrefix(plain.URL, "http")}, allowAll); r.Up || !strings.Contains(r.Detail, "404") {
		t.Fatalf("ws refused: %+v", r)
	}
	if r := run(t, Spec{Kind: "dns", Target: "localhost", DNSType: "A", DNSExpect: "127.0.0.1"}, allowAll); !r.Up {
		t.Fatalf("dns: %+v", r)
	}
	if r := run(t, Spec{Kind: "dns", Target: "raynodes-guard-test.invalid", DNSType: "A", DNSServer: "169.254.169.254"}, ControllerGuard); r.Up || !strings.Contains(r.Detail, "link-local") {
		t.Fatalf("dns server not guarded: %+v", r)
	}
}

func TestValidate(t *testing.T) {
	bad := []Spec{
		{Kind: "http", Target: "file:///etc/passwd"}, {Kind: "http", Target: "http://user:pw@x/"}, {Kind: "tcp", Target: "x"},
		{Kind: "db", DBKind: "oracle", Target: "x:1"}, {Kind: "ping", Target: "a b"}, {Kind: "ping", Target: "x", Count: 99},
		{Kind: "dns", Target: "x", DNSType: "ANY"}, {Kind: "websocket", Target: "http://x"}, {Kind: "json", Target: "http://x"}, {Kind: "gopher"},
	}
	for _, s := range bad {
		if s.Validate() == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestPingLoopback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	r := run(t, Spec{Kind: "ping", Target: "127.0.0.1", Count: 3}, allowAll)
	if strings.Contains(r.Detail, "not permitted") {
		t.Skip(r.Detail)
	}
	if !r.Up || r.LossPct == nil || *r.LossPct != 0 || r.JitterMs == nil {
		t.Fatalf("%+v", r)
	}
	if r := run(t, Spec{Kind: "ping", Target: "127.0.0.1"}, ControllerGuard); r.Up || !errors.Is(ControllerGuard(net.ParseIP("127.0.0.1")), ErrBlocked) {
		t.Fatalf("guard: %+v", r)
	}
}
