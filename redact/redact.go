// Package redact removes credentials from free text (log lines) before it is
// stored or shown. It is applied on the node and again on the controller.
// It is deliberately conservative: it masks values, never whole lines, so
// the context needed for troubleshooting survives.
package redact

import (
	"regexp"
	"strings"
)

const Mask = "[REDACTED]"

var rules = []struct {
	re   *regexp.Regexp
	repl string
}{
	// PEM private keys (possibly truncated to a single line).
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), Mask},
	// Authorization headers and bearer/basic credentials.
	{regexp.MustCompile(`(?i)\b(authorization|proxy-authorization)(\s*[:=]\s*)("?)(?:(bearer|basic|token|digest)\s+)?[^\s",;]+`), "$1$2$3$4 " + Mask},
	{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`), "Bearer " + Mask},
	// key=value / key: value / "key":"value" for secret-looking keys.
	{regexp.MustCompile(`(?i)("?[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?id|cookie|credentials?)"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`), "$1" + Mask},
	// Credentials embedded in URLs.
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`), "$1" + Mask + "@"},
	// Well-known token formats.
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), Mask},               // JWT
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), Mask},                                                   // AWS access key id
	{regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b`), Mask},                 // GitHub
	{regexp.MustCompile(`\b(xox[abpors]-[A-Za-z0-9-]{10,})\b`), Mask},                                           // Slack
	{regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b`), Mask}, // API keys
	{regexp.MustCompile(`\bRAY-[A-Z0-9]{4,}(-[A-Z0-9]{4,})+\b`), Mask},                                          // RayNodes enrolment codes
}

// String returns s with credentials masked.
func String(s string) string {
	if s == "" {
		return s
	}
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// Truncate cuts s to at most n bytes without splitting a UTF-8 sequence.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
