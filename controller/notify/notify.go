// Package notify delivers RayNodes events to notification services.
// Every channel uses HTTPS or SMTP with TLS; there is no plaintext fallback.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Channel struct {
	ID      string `json:"id"`
	Type    string `json:"type"` // ntfy gotify telegram discord slack webhook email
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"`
	Token   string `json:"token,omitempty"` // secret
	ChatID  string `json:"chat_id,omitempty"`
	// email
	SMTPHost string `json:"smtp_host,omitempty"`
	SMTPPort int    `json:"smtp_port,omitempty"`
	SMTPUser string `json:"smtp_user,omitempty"`
	SMTPPass string `json:"smtp_pass,omitempty"` // secret
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	// Events to deliver; empty = all.
	Events []string `json:"events,omitempty"`
}

type Event struct {
	Kind     string    `json:"event"` // alert.opened alert.resolved node.enrolled node.revoked update.available test
	Title    string    `json:"title"`
	Message  string    `json:"message"`
	NodeID   string    `json:"node_id,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	Severity string    `json:"severity"` // info | warning | critical
	At       time.Time `json:"at"`
}

var (
	idRE     = regexp.MustCompile(`^[a-z0-9]{6,32}$`)
	chatRE   = regexp.MustCompile(`^-?[0-9]{1,20}$|^@[A-Za-z0-9_]{5,32}$`)
	tgTokRE  = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,60}$`)
	emailRE  = regexp.MustCompile(`^[^@\s<>,;]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	hostRE   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	knownEvt = map[string]bool{"alert.opened": true, "alert.resolved": true, "node.enrolled": true, "node.revoked": true, "update.available": true, "security": true, "container.restarted": true, "container.oom": true, "backup.failed": true}
)

// TelegramBase is the Telegram Bot API; tests override it.
var TelegramBase = "https://api.telegram.org"

func httpsURL(u string) bool {
	p, err := url.Parse(u)
	return err == nil && p.Scheme == "https" && p.Host != "" && p.User == nil
}

func (c *Channel) Validate() error {
	if !idRE.MatchString(c.ID) || len(c.Name) == 0 || len(c.Name) > 60 {
		return errors.New("invalid channel id or name")
	}
	for _, e := range c.Events {
		if !knownEvt[e] {
			return fmt.Errorf("unknown event %q", e)
		}
	}
	switch c.Type {
	case "ntfy", "gotify", "discord", "slack", "webhook":
		if !httpsURL(c.URL) {
			return errors.New("URL must be https://")
		}
		if c.Type == "gotify" && c.Token == "" {
			return errors.New("Gotify needs an application token")
		}
	case "telegram":
		if !tgTokRE.MatchString(c.Token) || !chatRE.MatchString(c.ChatID) {
			return errors.New("Telegram needs a bot token (123456:ABC...) and a chat ID")
		}
	case "email":
		if !hostRE.MatchString(c.SMTPHost) || c.SMTPPort < 1 || c.SMTPPort > 65535 || !emailRE.MatchString(c.From) {
			return errors.New("email needs SMTP host, port and a From address")
		}
		for _, to := range strings.Split(c.To, ",") {
			if !emailRE.MatchString(strings.TrimSpace(to)) {
				return errors.New("invalid To address")
			}
		}
	default:
		return errors.New("unknown channel type")
	}
	return nil
}

func (c *Channel) Wants(kind string) bool {
	if kind == "test" || len(c.Events) == 0 {
		return true
	}
	for _, e := range c.Events {
		if e == kind || (e == "alert.opened" && kind == "alert") {
			return true
		}
	}
	return false
}

var client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func post(ctx context.Context, u, ctype string, body []byte, hdr map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return redact(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// redact strips URLs (which may contain tokens) from transport errors.
func redact(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s request failed: %v", ue.Op, ue.Err)
	}
	return err
}

func prio(sev string) (ntfy string, gotify int) {
	switch sev {
	case "critical":
		return "urgent", 8
	case "warning":
		return "high", 5
	}
	return "default", 2
}

func Send(ctx context.Context, c Channel, e Event) error {
	text := e.Title
	if e.Message != "" && e.Message != e.Title {
		text += "\n" + e.Message
	}
	switch c.Type {
	case "ntfy":
		p, _ := prio(e.Severity)
		h := map[string]string{"Title": "RayNodes: " + e.Title, "Priority": p, "Tags": map[string]string{"critical": "rotating_light", "warning": "warning"}[e.Severity]}
		if c.Token != "" {
			h["Authorization"] = "Bearer " + c.Token
		}
		return post(ctx, c.URL, "text/plain; charset=utf-8", []byte(e.Message), h)
	case "gotify":
		_, p := prio(e.Severity)
		b, _ := json.Marshal(map[string]any{"title": "RayNodes: " + e.Title, "message": e.Message, "priority": p})
		return post(ctx, strings.TrimRight(c.URL, "/")+"/message", "application/json", b, map[string]string{"X-Gotify-Key": c.Token})
	case "telegram":
		b, _ := json.Marshal(map[string]any{"chat_id": c.ChatID, "text": "RayNodes: " + text, "disable_web_page_preview": true})
		return post(ctx, TelegramBase+"/bot"+c.Token+"/sendMessage", "application/json", b, nil)
	case "discord":
		b, _ := json.Marshal(map[string]any{"content": "**RayNodes:** " + text, "allowed_mentions": map[string]any{"parse": []string{}}})
		return post(ctx, c.URL, "application/json", b, nil)
	case "slack":
		b, _ := json.Marshal(map[string]string{"text": "*RayNodes:* " + text})
		return post(ctx, c.URL, "application/json", b, nil)
	case "webhook":
		b, _ := json.Marshal(map[string]any{"event": e.Kind, "title": e.Title, "message": e.Message, "node_id": e.NodeID, "hostname": e.Hostname,
			"severity": e.Severity, "at": e.At.UTC().Format(time.RFC3339), "text": "RayNodes: " + text, "content": "RayNodes: " + text})
		return post(ctx, c.URL, "application/json", b, nil)
	case "email":
		return sendMail(ctx, c, e)
	}
	return errors.New("unknown channel type")
}

func header(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

func sendMail(ctx context.Context, c Channel, e Event) error {
	addr := net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort))
	tcfg := &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if c.SMTPPort == 465 {
		conn, err = tls.DialWithDialer(d, "tcp", addr, tcfg)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	cl, err := smtp.NewClient(conn, c.SMTPHost)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.SMTPPort != 465 {
		// Fail closed: never send credentials or content without TLS.
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not offer STARTTLS; refusing to send unencrypted")
		}
		if err := cl.StartTLS(tcfg); err != nil {
			return err
		}
	}
	if c.SMTPUser != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.SMTPUser, c.SMTPPass, c.SMTPHost)); err != nil {
			return errors.New("SMTP authentication failed")
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return err
	}
	tos := strings.Split(c.To, ",")
	for i := range tos {
		tos[i] = strings.TrimSpace(tos[i])
		if err := cl.Rcpt(tos[i]); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		header(c.From), header(strings.Join(tos, ", ")), header("RayNodes: "+e.Title), e.At.Format(time.RFC1123Z),
		strings.ReplaceAll(e.Message, "\n", "\r\n"))
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// Redacted returns a copy safe to send to the browser.
func (c Channel) Redacted() map[string]any {
	b, _ := json.Marshal(c)
	var m map[string]any
	json.Unmarshal(b, &m)
	delete(m, "token")
	delete(m, "smtp_pass")
	m["token_set"] = c.Token != ""
	m["smtp_pass_set"] = c.SMTPPass != ""
	if c.Type == "discord" || c.Type == "slack" || c.Type == "webhook" {
		// Webhook URLs are themselves credentials: show only the host.
		if p, err := url.Parse(c.URL); err == nil {
			m["url"] = ""
			m["url_host"] = p.Host
		}
	}
	return m
}
