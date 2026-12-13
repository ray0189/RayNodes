package server

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/controller/store"
)

var slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)

func (s *Server) handleStatusPages(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ps, err := s.Store.StatusPages()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, ps)
}

func (s *Server) handleStatusPageSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.StatusPage
		Delete bool `json:"delete"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Delete {
		if err := s.Store.DeleteStatusPage(req.ID); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		s.audit(rc.user.Username, "statuspage.delete", strconv.FormatInt(req.ID, 10), "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	p := req.StatusPage
	if err := s.validStatusPage(&p); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if ex, _ := s.Store.StatusPageBySlug(p.Slug); ex != nil && ex.ID != p.ID {
		writeErr(w, 400, "that address is already used")
		return
	}
	if ps, _ := s.Store.StatusPages(); p.ID == 0 && len(ps) >= 20 {
		writeErr(w, 400, "at most 20 status pages")
		return
	}
	if err := s.Store.SaveStatusPage(&p); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(rc.user.Username, "statuspage.save", p.Slug, "success", strconv.Itoa(len(p.Monitors))+" monitors, enabled="+strconv.FormatBool(p.Enabled), rc.ip)
	writeJSON(w, 200, p)
}

func (s *Server) validStatusPage(p *store.StatusPage) error {
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	p.Title = strings.TrimSpace(p.Title)
	if !slugRE.MatchString(p.Slug) {
		return errors.New("address must be 2-40 lowercase letters, digits or dashes")
	}
	if p.Title == "" || len(p.Title) > 80 {
		return errors.New("title required (max 80 chars)")
	}
	if len(p.Monitors) > 50 {
		return errors.New("at most 50 monitors per page")
	}
	seen := map[int64]bool{}
	var ids []int64
	for _, id := range p.Monitors {
		if seen[id] {
			continue
		}
		seen[id] = true
		if m, err := s.Store.Monitor(id); err != nil || m == nil {
			return errors.New("unknown monitor")
		}
		ids = append(ids, id)
	}
	if ids == nil {
		ids = []int64{}
	}
	p.Monitors = ids
	return nil
}

// Public view. It deliberately carries no targets, hosts, IPs, error
// details, probe locations or internal names: only the public name,
// current state and daily uptime.
type publicMonitor struct {
	Name      string      `json:"name"`
	Status    string      `json:"status"` // up | down | unknown
	Uptime90d *float64    `json:"uptime_90d"`
	Days      []publicDay `json:"days"`
}

type publicDay struct {
	Day    int64    `json:"day"`
	Uptime *float64 `json:"uptime"` // nil: no data
}

type publicPage struct {
	Title     string          `json:"title"`
	Status    string          `json:"status"` // operational | degraded | unknown
	Monitors  []publicMonitor `json:"monitors"`
	UpdatedAt int64           `json:"updated_at"`
}

var publicCache = newTTLCache(30 * time.Second)

// handlePublicStatus serves GET /api/public/status/{slug} without
// authentication, for enabled pages only. Responses are cached for 30 s
// so the endpoint cannot be used to load the database.
func (s *Server) handlePublicStatus(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if !slugRE.MatchString(slug) {
		writeErr(w, 404, "not found")
		return
	}
	if v, ok := publicCache.get(slug); ok {
		w.Header().Set("Cache-Control", "public, max-age=30")
		writeJSON(w, 200, v)
		return
	}
	p, err := s.Store.StatusPageBySlug(slug)
	if err != nil || p == nil || !p.Enabled {
		writeErr(w, 404, "not found")
		return
	}
	now := s.now()
	today := now.Unix() / 86400
	out := publicPage{Title: p.Title, Status: "operational", Monitors: []publicMonitor{}, UpdatedAt: now.Unix()}
	known := 0
	for _, id := range p.Monitors {
		m, err := s.Store.Monitor(id)
		if err != nil || m == nil {
			continue
		}
		name := m.PublicName
		if name == "" {
			name = m.Name
		}
		pm := publicMonitor{Name: name, Status: "unknown", Days: make([]publicDay, 90)}
		days, _ := s.Store.MonitorDaily(id, today-89)
		byDay := map[int64]store.DayStat{}
		up, total := 0, 0
		for _, d := range days {
			byDay[d.Day] = d
			up += d.Up
			total += d.Total
		}
		for i := range pm.Days {
			day := today - 89 + int64(i)
			pm.Days[i].Day = day
			if d, ok := byDay[day]; ok && d.Total > 0 {
				u := float64(d.Up) / float64(d.Total) * 100
				pm.Days[i].Uptime = &u
			}
		}
		if total > 0 {
			u := float64(up) / float64(total) * 100
			pm.Uptime90d = &u
		}
		if m.Enabled {
			v := s.monitorView(*m, now)
			if v.Up != nil && v.Last != nil && now.Unix()-v.Last.TS < int64(3*m.IntervalSec+300) {
				pm.Status = map[bool]string{true: "up", false: "down"}[*v.Up]
				known++
				if !*v.Up {
					out.Status = "degraded"
				}
			}
		}
		out.Monitors = append(out.Monitors, pm)
	}
	if known == 0 {
		out.Status = "unknown"
	}
	publicCache.put(slug, out)
	w.Header().Set("Cache-Control", "public, max-age=30")
	writeJSON(w, 200, out)
}
