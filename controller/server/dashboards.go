package server

// Custom dashboards: named sets of chart panels over the series API. A
// dashboard stores only which series to draw; the data is fetched through
// /api/nodes/{id}/series, which enforces the viewer's permissions, so
// sharing a dashboard never shares access to a device.

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/raynodes/raynodes/controller/store"
)

type dashPanel struct {
	Title string   `json:"title"`
	Node  string   `json:"node"`
	Keys  []string `json:"keys"`
	Unit  string   `json:"unit"` // pct bytes bps num temp
}

type dashSpec struct {
	Range  int         `json:"range"` // seconds
	Panels []dashPanel `json:"panels"`
}

var (
	dashKeyRE   = regexp.MustCompile(`^[A-Za-z0-9_*-]+(\.[A-Za-z0-9_*-]+){0,4}$`)
	dashUnits   = map[string]bool{"pct": true, "bytes": true, "bps": true, "num": true, "temp": true}
	dashRanges  = map[int]bool{3600: true, 21600: true, 86400: true, 604800: true, 2592000: true, 31536000: true}
	maxDashUser = 50
)

// validDashSpec checks a spec; nodes must exist (permission is checked when
// the data is read, not here).
func (s *Server) validDashSpec(raw string) (string, string) {
	var sp dashSpec
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > 64<<10 || dec.Decode(&sp) != nil {
		return "", "invalid dashboard definition"
	}
	if sp.Range == 0 {
		sp.Range = 86400
	}
	if !dashRanges[sp.Range] {
		return "", "range must be 1 h, 6 h, 24 h, 7 d, 30 d or 1 y"
	}
	if len(sp.Panels) > 24 {
		return "", "at most 24 panels"
	}
	for i := range sp.Panels {
		p := &sp.Panels[i]
		p.Title = strings.TrimSpace(p.Title)
		if p.Title == "" || utf8.RuneCountInString(p.Title) > 80 {
			return "", "each panel needs a title (up to 80 characters)"
		}
		if n, err := s.Store.GetNode(p.Node); err != nil || n == nil {
			return "", "panel " + strconv.Itoa(i+1) + ": unknown device"
		}
		if len(p.Keys) == 0 || len(p.Keys) > 8 {
			return "", "panel " + strconv.Itoa(i+1) + ": 1 to 8 series"
		}
		for _, k := range p.Keys {
			if !dashKeyRE.MatchString(k) {
				return "", "panel " + strconv.Itoa(i+1) + ": invalid series name " + clip(k, 40)
			}
		}
		if p.Unit == "" {
			p.Unit = "num"
		}
		if !dashUnits[p.Unit] {
			return "", "panel " + strconv.Itoa(i+1) + ": invalid unit"
		}
	}
	b, _ := json.Marshal(sp)
	return string(b), ""
}

func (s *Server) handleDashboards(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	ds, err := s.Store.Dashboards()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	out := []store.Dashboard{}
	for _, d := range ds {
		if d.Shared || d.Owner == rc.user.Username || rc.user.Role == "admin" {
			out = append(out, d)
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleDashboardSave(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		store.Dashboard
		Delete bool `json:"delete"`
	}
	if !decode(w, r, &req) {
		return
	}
	var existing *store.Dashboard
	if req.ID != 0 {
		ds, _ := s.Store.Dashboards()
		for i := range ds {
			if ds[i].ID == req.ID {
				existing = &ds[i]
			}
		}
		if existing == nil || (existing.Owner != rc.user.Username && rc.user.Role != "admin") {
			writeErr(w, 404, "not found")
			return
		}
	}
	if req.Delete {
		if existing == nil {
			writeErr(w, 404, "not found")
			return
		}
		s.Store.DeleteDashboard(req.ID)
		s.audit(rc.user.Username, "dashboard.delete", existing.Name, "success", "", rc.ip)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	d := req.Dashboard
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" || utf8.RuneCountInString(d.Name) > 80 {
		writeErr(w, 400, "a name is required (up to 80 characters)")
		return
	}
	spec, msg := s.validDashSpec(d.Spec)
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	d.Spec, d.UpdatedAt = spec, s.now().Unix()
	if existing != nil {
		d.Owner = existing.Owner
	} else {
		d.Owner = rc.user.Username
		ds, _ := s.Store.Dashboards()
		n := 0
		for _, x := range ds {
			if x.Owner == d.Owner {
				n++
			}
		}
		if n >= maxDashUser {
			writeErr(w, 400, "too many dashboards")
			return
		}
	}
	if err := s.Store.SaveDashboard(&d); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(rc.user.Username, "dashboard.save", d.Name, "success", "", rc.ip)
	writeJSON(w, 200, d)
}
