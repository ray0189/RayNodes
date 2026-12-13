package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/notify"
	"github.com/raynodes/raynodes/controller/store"
)

var tcpTargetRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$|^\[[0-9a-fA-F:]+\]:[0-9]{1,5}$`)

func validMonitor(m *store.Monitor) error {
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" || len(m.Name) > 80 {
		return errors.New("name required (max 80 chars)")
	}
	switch m.Kind {
	case "http", "keyword":
		u, err := url.Parse(m.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return errors.New("target must be an http(s):// URL without credentials")
		}
		if m.Kind == "keyword" && (m.Keyword == "" || len(m.Keyword) > 200) {
			return errors.New("keyword required")
		}
	case "tcp":
		if !tcpTargetRE.MatchString(m.Target) {
			return errors.New("target must be host:port")
		}
		if p, _ := strconv.Atoi(m.Target[strings.LastIndex(m.Target, ":")+1:]); p < 1 || p > 65535 {
			return errors.New("invalid port")
		}
	default:
		return errors.New("kind must be http, keyword or tcp")
	}
	if m.IntervalSec == 0 {
		m.IntervalSec = 60
	}
	if m.TimeoutSec == 0 {
		m.TimeoutSec = 10
	}
	if m.IntervalSec < 20 || m.IntervalSec > 86400 || m.TimeoutSec < 1 || m.TimeoutSec > 60 || m.TimeoutSec >= m.IntervalSec {
		return errors.New("interval 20s-24h, timeout 1-60s and shorter than the interval")
	}
	if m.ExpectStatus != 0 && (m.ExpectStatus < 100 || m.ExpectStatus > 599) {
		return errors.New("invalid expected status")
	}
	return nil
}

// probe runs one check. It never follows more than 5 redirects and reads at
// most 1 MiB of body.
func probe(ctx context.Context, m store.Monitor) store.MonitorResult {
	start := time.Now()
	r := store.MonitorResult{TS: start.Unix()}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(m.TimeoutSec)*time.Second)
	defer cancel()
	fail := func(d string) store.MonitorResult {
		r.Ms, r.Detail = time.Since(start).Milliseconds(), d
		return r
	}
	if m.Kind == "tcp" {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", m.Target)
		if err != nil {
			return fail(shortErr(err))
		}
		c.Close()
		r.Up, r.Ms, r.Detail = true, time.Since(start).Milliseconds(), "connected"
		return r
	}
	cl := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, Proxy: nil},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, "GET", m.Target, nil)
	if err != nil {
		return fail("bad URL")
	}
	req.Header.Set("User-Agent", "RayNodes-Uptime/1")
	resp, err := cl.Do(req)
	if err != nil {
		return fail(shortErr(err))
	}
	defer resp.Body.Close()
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		d := int(time.Until(resp.TLS.PeerCertificates[0].NotAfter).Hours() / 24)
		r.CertDays = &d
	}
	okStatus := resp.StatusCode < 400
	if m.ExpectStatus != 0 {
		okStatus = resp.StatusCode == m.ExpectStatus
	}
	if !okStatus {
		return fail(fmt.Sprintf("HTTP %d", resp.StatusCode))
	}
	if m.Kind == "keyword" {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if !strings.Contains(string(body), m.Keyword) {
			return fail(fmt.Sprintf("HTTP %d, keyword not found", resp.StatusCode))
		}
	}
	r.Up, r.Ms, r.Detail = true, time.Since(start).Milliseconds(), fmt.Sprintf("HTTP %d", resp.StatusCode)
	return r
}

func shortErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	return truncate(err.Error(), 160)
}

type monState struct {
	last     time.Time
	up       *bool
	fails    int
	certWarn bool
}

// RunUptime checks due monitors. A monitor is reported down after two
// consecutive failures (to avoid flapping on one lost packet).
func (s *Server) RunUptime(ctx context.Context) {
	states := map[int64]*monState{}
	var mu sync.Mutex
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		ms, err := s.Store.Monitors()
		if err != nil {
			continue
		}
		now := time.Now()
		for _, m := range ms {
			if !m.Enabled {
				continue
			}
			mu.Lock()
			st := states[m.ID]
			if st == nil {
				st = &monState{}
				states[m.ID] = st
			}
			due := now.Sub(st.last) >= time.Duration(m.IntervalSec)*time.Second
			if due {
				st.last = now
			}
			mu.Unlock()
			if !due {
				continue
			}
			go func(m store.Monitor, st *monState) {
				res := probe(ctx, m)
				_ = s.Store.AddMonitorResult(m.ID, res)
				mu.Lock()
				defer mu.Unlock()
				if res.Up {
					st.fails = 0
				} else {
					st.fails++
				}
				var nowUp bool
				switch {
				case res.Up:
					nowUp = true
				case st.fails >= 2:
					nowUp = false
				default:
					return // single failure: wait for confirmation
				}
				if st.up != nil && *st.up != nowUp {
					if nowUp {
						s.emit(notify.Event{Kind: "alert.resolved", Title: m.Name + " is back up", Message: m.Target + " " + res.Detail + fmt.Sprintf(" (%d ms)", res.Ms)})
					} else {
						s.emit(notify.Event{Kind: "alert.opened", Title: m.Name + " is down", Message: m.Target + ": " + res.Detail, Severity: "critical"})
					}
					s.audit("system", "monitor."+map[bool]string{true: "up", false: "down"}[nowUp], m.Name, "success", res.Detail, "")
				}
				st.up = &nowUp
				if res.CertDays != nil {
					if *res.CertDays <= 14 && !st.certWarn {
						st.certWarn = true
						s.emit(notify.Event{Kind: "alert.opened", Title: fmt.Sprintf("TLS certificate for %s expires in %d days", m.Name, *res.CertDays), Message: m.Target, Severity: "warning"})
					} else if *res.CertDays > 14 {
						st.certWarn = false
					}
				}
			}(m, st)
		}
	}
}

type monitorView struct {
	store.Monitor
	Up       *bool                 `json:"up"`
	Last     *store.MonitorResult  `json:"last"`
	Uptime24 *float64              `json:"uptime_24h"`
	Uptime7d *float64              `json:"uptime_7d"`
	AvgMs    int64                 `json:"avg_ms"`
	Recent   []store.MonitorResult `json:"recent"`
}

func (s *Server) handleMonitors(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ms, err := s.Store.Monitors()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	out := []monitorView{}
	now := time.Now()
	for _, m := range ms {
		v := monitorView{Monitor: m, Recent: []store.MonitorResult{}}
		res, _ := s.Store.MonitorResults(m.ID, now.Add(-7*24*time.Hour))
		var up7, n7, up24, n24, sumMs int
		for _, x := range res {
			n7++
			if x.Up {
				up7++
			}
			if x.TS >= now.Add(-24*time.Hour).Unix() {
				n24++
				sumMs += int(x.Ms)
				if x.Up {
					up24++
				}
			}
		}
		if n7 > 0 {
			p := float64(up7) / float64(n7) * 100
			v.Uptime7d = &p
			last := res[len(res)-1]
			v.Last, v.Up = &last, &last.Up
			k := len(res) - 60
			if k < 0 {
				k = 0
			}
			v.Recent = res[k:]
		}
		if n24 > 0 {
			p := float64(up24) / float64(n24) * 100
			v.Uptime24, v.AvgMs = &p, int64(sumMs/n24)
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleMonitorSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.Monitor
		Delete bool `json:"delete"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Delete {
		if err := s.Store.DeleteMonitor(req.ID); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		s.audit(rc.user.Username, "monitor.delete", strconv.FormatInt(req.ID, 10), "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if err := validMonitor(&req.Monitor); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if ms, _ := s.Store.Monitors(); req.ID == 0 && len(ms) >= 200 {
		writeErr(w, 400, "at most 200 monitors")
		return
	}
	if err := s.Store.SaveMonitor(&req.Monitor); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(rc.user.Username, "monitor.save", req.Name, "success", req.Kind+" "+truncate(req.Target, 200), rc.ip)
	writeJSON(w, 200, req.Monitor)
}

// handleMonitorTest runs a check once without saving it.
func (s *Server) handleMonitorTest(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var m store.Monitor
	if !decode(w, r, &m) {
		return
	}
	if err := validMonitor(&m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, probe(r.Context(), m))
}
