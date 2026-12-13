package integration

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNotificationChannels(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	recv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.URL.Path+" "+string(b))
		mu.Unlock()
	}))
	defer recv.Close()
	http.DefaultTransport.(*http.Transport).TLSClientConfig = recv.Client().Transport.(*http.Transport).TLSClientConfig
	defer func() { http.DefaultTransport.(*http.Transport).TLSClientConfig = nil }()

	e := newEnv(t)
	secretURL := recv.URL + "/hook/SECRETPATH"
	ch := map[string]any{"id": "chan01", "type": "webhook", "name": "Ops", "enabled": true, "url": secretURL}
	if code := e.call("POST", "/api/notify/channels", map[string]any{"channel": ch}, nil); code == 200 {
		t.Fatal("saving a channel must require re-authentication")
	}
	if code := e.call("POST", "/api/notify/channels", map[string]any{"channel": map[string]any{"id": "chan02", "type": "ntfy", "name": "x", "url": "http://ntfy.sh/x"}, "password": adminPW}, nil); code != 400 {
		t.Fatal("plaintext URL accepted")
	}
	if code := e.call("POST", "/api/notify/channels", map[string]any{"channel": ch, "password": adminPW}, nil); code != 200 {
		t.Fatalf("save: %d", code)
	}
	// Secrets are sealed at rest and redacted in the API.
	if v := e.srv.Store.Setting("notify_channels", ""); strings.Contains(v, "SECRETPATH") {
		t.Fatal("webhook URL stored in plain text")
	}
	var list []map[string]any
	e.call("GET", "/api/notify/channels", nil, &list)
	if len(list) != 1 || strings.Contains(list[0]["url"].(string), "SECRETPATH") {
		t.Fatalf("list leaks secret: %v", list)
	}
	// Re-saving with a blank URL keeps the stored one.
	ch["url"] = ""
	ch["name"] = "Ops team"
	if code := e.call("POST", "/api/notify/channels", map[string]any{"channel": ch, "password": adminPW}, nil); code != 200 {
		t.Fatalf("resave: %d", code)
	}
	if code := e.call("POST", "/api/notify/test", map[string]string{"id": "chan01"}, nil); code != 200 {
		t.Fatalf("test send: %d", code)
	}
	// A real event (user creation) is delivered too.
	e.call("POST", "/api/users", map[string]any{"username": "carol", "password": "correct horse battery staple 9", "role": "viewer", "password_confirm": adminPW, "current_password": adminPW}, nil)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(bodies)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) < 1 || !strings.HasPrefix(bodies[0], "/hook/SECRETPATH ") || !strings.Contains(bodies[0], "Test notification") {
		t.Fatalf("delivered: %v", bodies)
	}
}
