package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateRejectsPlaintextAndBadInput(t *testing.T) {
	bad := []Channel{
		{ID: "abcdef", Name: "x", Type: "ntfy", URL: "http://ntfy.sh/t"},
		{ID: "abcdef", Name: "x", Type: "webhook", URL: "https://user:pw@h/x"},
		{ID: "abcdef", Name: "x", Type: "telegram", Token: "nope", ChatID: "1"},
		{ID: "abcdef", Name: "x", Type: "email", SMTPHost: "smtp.x.com", SMTPPort: 587, From: "a@x.com", To: "b@x.com\r\nBcc: c@x.com"},
		{ID: "ABC", Name: "x", Type: "slack", URL: "https://hooks.slack.com/x"},
		{ID: "abcdef", Name: "x", Type: "slack", URL: "https://hooks.slack.com/x", Events: []string{"bogus"}},
	}
	for i, c := range bad {
		if c.Validate() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	ok := Channel{ID: "abcdef", Name: "x", Type: "email", SMTPHost: "smtp.x.com", SMTPPort: 587, From: "a@x.com", To: "b@x.com, c@y.org"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSendFormats(t *testing.T) {
	var got []map[string]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, map[string]string{"path": r.URL.Path, "body": string(b), "title": r.Header.Get("Title"),
			"prio": r.Header.Get("Priority"), "auth": r.Header.Get("Authorization"), "gk": r.Header.Get("X-Gotify-Key")})
	}))
	defer srv.Close()
	old := client
	client = srv.Client()
	defer func() { client = old }()
	TelegramBase = srv.URL
	e := Event{Kind: "alert.opened", Title: "CPU high", Message: "CPU high on web1 (95% ≥ 90%)", Severity: "critical", At: time.Now()}
	chans := []Channel{
		{Type: "ntfy", URL: srv.URL + "/topic", Token: "tk_abc"},
		{Type: "gotify", URL: srv.URL, Token: "gtok"},
		{Type: "telegram", Token: "12345:abcdefghijklmnopqrstuvwxyzABCDEFGH", ChatID: "42"},
		{Type: "discord", URL: srv.URL + "/d"},
	}
	for _, c := range chans {
		if err := Send(t.Context(), c, e); err != nil {
			t.Fatal(c.Type, err)
		}
	}
	if got[0]["prio"] != "urgent" || got[0]["auth"] != "Bearer tk_abc" || !strings.Contains(got[0]["title"], "CPU high") {
		t.Fatalf("ntfy: %v", got[0])
	}
	if got[1]["path"] != "/message" || got[1]["gk"] != "gtok" {
		t.Fatalf("gotify: %v", got[1])
	}
	var tg map[string]any
	json.Unmarshal([]byte(got[2]["body"]), &tg)
	if got[2]["path"] != "/bot12345:abcdefghijklmnopqrstuvwxyzABCDEFGH/sendMessage" || tg["chat_id"] != "42" {
		t.Fatalf("telegram: %v", got[2])
	}
	if !strings.Contains(got[3]["body"], `"parse":[]`) {
		t.Fatal("discord must disable mentions")
	}
}

func TestRedactedHidesSecrets(t *testing.T) {
	c := Channel{Type: "discord", URL: "https://discord.com/api/webhooks/1/SECRET", Token: "t", SMTPPass: "p"}
	b, _ := json.Marshal(c.Redacted())
	if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), `"t"`) || strings.Contains(string(b), `"p"`) {
		t.Fatal(string(b))
	}
}

func TestEmailRefusesWithoutSTARTTLS(t *testing.T) {
	// A fake SMTP server that does not offer STARTTLS.
	ln, _ := newPlainSMTP(t)
	host, port, _ := strings.Cut(ln, ":")
	c := Channel{Type: "email", SMTPHost: host, SMTPPort: atoi(port), From: "a@x.com", To: "b@x.com", SMTPUser: "u", SMTPPass: "secret"}
	err := Send(t.Context(), c, Event{Title: "t", At: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected refusal, got %v", err)
	}
}
