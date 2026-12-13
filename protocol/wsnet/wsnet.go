// Package wsnet adapts WebSocket connections (the outer, Cloudflare-terminated
// transport) to net.Conn so the inner TLS layer can run over them.
package wsnet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/time/rate"
)

// MaxMessage bounds a single WebSocket message. Inner TLS records are <=16 KiB.
const MaxMessage = 256 << 10

// EndpointURL turns a controller base URL into a WebSocket URL. Plain http/ws
// is only accepted for loopback hosts (the co-located Host agent and tests);
// the inner TLS layer still provides end-to-end protection in every case.
func EndpointURL(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https", "wss":
		u.Scheme = "wss"
	case "http", "ws":
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("controller URL must use https:// (http is allowed only for loopback)")
		}
		u.Scheme = "ws"
	default:
		return "", errors.New("controller URL must use https://")
	}
	u.Path = path
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

func Dial(ctx context.Context, wsURL string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"User-Agent": {"raynodes-agent"}}})
	if err != nil {
		return nil, err
	}
	c.SetReadLimit(MaxMessage)
	return websocket.NetConn(context.Background(), c, websocket.MessageBinary), nil
}

func Accept(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return nil, err
	}
	c.SetReadLimit(MaxMessage)
	return websocket.NetConn(context.Background(), c, websocket.MessageBinary), nil
}

// RateLimit wraps conn so writes are limited to bytesPerSec (0 = unlimited).
func RateLimit(conn net.Conn, bytesPerSec int) net.Conn {
	if bytesPerSec <= 0 {
		return conn
	}
	burst := 32 << 10
	if bytesPerSec > burst {
		burst = bytesPerSec
	}
	return &limitedConn{Conn: conn, lim: rate.NewLimiter(rate.Limit(bytesPerSec), burst)}
}

type limitedConn struct {
	net.Conn
	lim *rate.Limiter
}

func (l *limitedConn) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n := len(p) - written
		if n > l.lim.Burst() {
			n = l.lim.Burst()
		}
		if err := l.lim.WaitN(context.Background(), n); err != nil {
			return written, err
		}
		m, err := l.Conn.Write(p[written : written+n])
		written += m
		if err != nil {
			return written, err
		}
	}
	return written, nil
}
