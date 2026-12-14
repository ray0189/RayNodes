package ops

// Security collectors, run in the privileged helper (read-only):
//
//   sec.fim     hashes a fixed set of security-relevant files (plus any extra
//               patterns in the node's own policy) and returns only metadata
//               and SHA-256 digests, never file contents.
//   sec.logins  reads sshd records from the journal after a cursor and
//               returns parsed login events (user, source address, method).

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

func init() {
	rpcs["sec.fim"] = secFIM
	rpcs["sec.logins"] = secLogins
}

// DefaultFIMPaths are watched on every node. Globs are expanded.
var DefaultFIMPaths = []string{
	"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow",
	"/etc/sudoers", "/etc/sudoers.d/*",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
	"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*",
	"/etc/ld.so.preload", "/etc/pam.d/*", "/etc/hosts",
	"/etc/systemd/system/*.service", "/etc/raynodes/agent.json",
}

const (
	maxFIMFiles    = 2000
	maxFIMPatterns = 64
	maxFIMHashSize = 64 << 20
)

type FileState struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"` // empty when too large or unreadable
	Size   int64  `json:"size"`
	Mode   string `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	MTime  int64  `json:"mtime"`
}

// fimRoot is prefixed to every path (tests point it at a fixture tree).
var fimRoot = ""

func (p Policy) fimPatterns() []string {
	pats := append([]string(nil), DefaultFIMPaths...)
	for _, x := range p.FIMPaths {
		if len(pats) >= maxFIMPatterns+len(DefaultFIMPaths) {
			break
		}
		if filepath.IsAbs(x) && !strings.Contains(x, "..") {
			pats = append(pats, filepath.Clean(x))
		}
	}
	return pats
}

func secFIM(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	return scanFIM(ctx, e.Policy.fimPatterns())
}

func scanFIM(ctx context.Context, patterns []string) ([]FileState, error) {
	seen := map[string]bool{}
	var out []FileState
	for _, pat := range patterns {
		matches, _ := filepath.Glob(fimRoot + pat)
		for _, m := range matches {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if len(out) >= maxFIMFiles || seen[m] {
				continue
			}
			seen[m] = true
			fi, err := os.Lstat(m)
			if err != nil || fi.IsDir() {
				continue
			}
			st := FileState{Path: strings.TrimPrefix(m, fimRoot), Size: fi.Size(), Mode: fi.Mode().String(), MTime: fi.ModTime().Unix()}
			if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
				st.UID, st.GID = int(sys.Uid), int(sys.Gid)
			}
			if fi.Mode().IsRegular() && fi.Size() <= maxFIMHashSize {
				st.SHA256 = hashFile(m)
			} else if fi.Mode()&os.ModeSymlink != 0 {
				if t, err := os.Readlink(m); err == nil {
					h := sha256.Sum256([]byte("link:" + t))
					st.SHA256 = hex.EncodeToString(h[:])
				}
			}
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func hashFile(p string) string {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxFIMHashSize)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ------------------------------------------------------------ SSH logins

type LoginEvent struct {
	TS     int64  `json:"ts"`
	Result string `json:"result"` // accepted | failed | invalid_user
	User   string `json:"user"`
	From   string `json:"from"`
	Method string `json:"method,omitempty"`
}

type LoginBatch struct {
	Events []LoginEvent `json:"events"`
	Cursor string       `json:"cursor"`
	More   bool         `json:"more,omitempty"`
}

var (
	sshAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S{1,64}) from (\S+) port \d+`)
	sshFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S{1,64}) from (\S+) port \d+`)
	sshInvalid  = regexp.MustCompile(`^Invalid user (\S{0,64}) from (\S+)(?: port \d+)?`)
)

const maxLoginRecords = 2000

// ParseSSHLine turns one sshd message into an event (ok=false if irrelevant).
func ParseSSHLine(msg string, ts int64) (LoginEvent, bool) {
	ev := LoginEvent{TS: ts}
	valid := func(ip string) bool { return net.ParseIP(ip) != nil }
	if m := sshAccepted.FindStringSubmatch(msg); m != nil && valid(m[3]) {
		ev.Result, ev.Method, ev.User, ev.From = "accepted", m[1], m[2], m[3]
		return ev, true
	}
	if m := sshFailed.FindStringSubmatch(msg); m != nil && valid(m[4]) {
		ev.Result, ev.Method, ev.User, ev.From = "failed", m[1], m[3], m[4]
		if m[2] != "" {
			ev.Result = "invalid_user"
		}
		return ev, true
	}
	if m := sshInvalid.FindStringSubmatch(msg); m != nil && valid(m[2]) {
		ev.Result, ev.User, ev.From = "invalid_user", m[1], m[2]
		return ev, true
	}
	return ev, false
}

func secLogins(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a struct {
		Cursor string `json:"cursor"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Cursor != "" && !cursorRE.MatchString(a.Cursor) {
		return nil, errors.New("invalid cursor")
	}
	argv := []string{"-o", "json", "--no-pager", "_COMM=sshd", "-n", "2000"}
	if a.Cursor != "" {
		argv = []string{"-o", "json", "--no-pager", "_COMM=sshd", "--after-cursor", a.Cursor}
	} else {
		argv = append(argv, "--since", "-24h")
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, journalCommand, argv...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("journal unavailable")
	}
	defer cmd.Wait()
	b := LoginBatch{Cursor: a.Cursor, Events: []LoginEvent{}}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		f, ok := ParseJournalJSON(sc.Bytes())
		if !ok {
			continue
		}
		b.Cursor = f.Cursor
		if ev, ok := ParseSSHLine(f.Line.Msg, f.Line.TS.Unix()); ok {
			b.Events = append(b.Events, ev)
		}
		if n++; n >= maxLoginRecords {
			b.More = true
			cancel()
			break
		}
	}
	return b, nil
}
