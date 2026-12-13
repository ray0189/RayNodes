package server

// Anomaly and forecast rules: both read the stored series (never the agent)
// and use the deterministic functions in controller/analyze.

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/raynodes/raynodes/controller/analyze"
	"github.com/raynodes/raynodes/controller/tsdb"
)

var metricKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,3}$`)

const (
	historyDays    = 29
	forecastDays   = 14
	maxHourlyRows  = historyDays*24 + 48
	nowWindow      = 15 * time.Minute
	minNowSamples  = 10
	forecastTTL    = 10 * time.Minute
	maxForecastFS  = 16
	cacheMaxNodes  = 2000
	minAnomalyK    = 3
	maxAnomalyK    = 10
	maxForecastDay = 90
)

// seriesCache holds per-node hourly history for the metrics rules use,
// refreshed once per hour, and short-lived current values.
type seriesCache struct {
	mu   sync.Mutex
	hist map[string]*nodeHistory
	cur  map[string]curVal
	fc   map[string]fcEntry
	want map[string]bool // metrics extracted on every history read
}

type nodeHistory struct {
	hour   int64
	points map[string][]analyze.Point
}

type curVal struct {
	at time.Time
	v  float64
	ok bool
}

type fcEntry struct {
	at  time.Time
	out []forecastView
}

func newSeriesCache() *seriesCache {
	return &seriesCache{hist: map[string]*nodeHistory{}, cur: map[string]curVal{}, fc: map[string]fcEntry{}}
}

// hourly returns hourly averages of metric for node over the last
// historyDays. A miss reads the device's history once and extracts every
// metric asked for so far, so all rules share one read per device per hour.
func (s *Server) hourly(node, metric string, now time.Time) []analyze.Point {
	c := s.series
	hour := now.Unix() / 3600
	c.mu.Lock()
	if c.want == nil {
		c.want = map[string]bool{}
	}
	if !c.want[metric] && len(c.want) < 64 {
		c.want[metric] = true
	}
	h := c.hist[node]
	if h != nil && h.hour == hour {
		if pts, ok := h.points[metric]; ok {
			c.mu.Unlock()
			return pts
		}
	}
	want := []string{metric}
	for m := range c.want {
		if m != metric {
			want = append(want, m)
		}
	}
	c.mu.Unlock()
	rows, err := s.Store.SeriesRange(node, tsdb.Hour.ID, now.Add(-historyDays*24*time.Hour).Unix(), now.Unix()+1, maxHourlyRows)
	if err != nil {
		return nil
	}
	got := make(map[string][]analyze.Point, len(want))
	for _, r := range rows {
		var m map[string]tsdb.Agg
		if tsdb.Decode(r.Data, &m) != nil {
			continue
		}
		for _, k := range want {
			if a, ok := m[k]; ok {
				got[k] = append(got[k], analyze.Point{TS: r.TS, V: a[0]})
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h = c.hist[node]; h == nil || h.hour != hour {
		if len(c.hist) >= cacheMaxNodes {
			c.hist = map[string]*nodeHistory{}
		}
		h = &nodeHistory{hour: hour, points: map[string][]analyze.Point{}}
		c.hist[node] = h
	}
	for _, k := range want {
		h.points[k] = got[k] // nil marks "no data" so it is not re-read this hour
	}
	return got[metric]
}

func (c *seriesCache) wantMetric(m string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.want == nil {
		c.want = map[string]bool{}
	}
	if len(c.want) < 64 {
		c.want[m] = true
	}
}

// current is the mean of the 1-minute averages over the last 15 minutes.
func (s *Server) current(node, metric string, now time.Time) (float64, bool) {
	c := s.series
	k := node + "\x00" + metric
	c.mu.Lock()
	if v, ok := c.cur[k]; ok && now.Sub(v.at) < time.Minute && !now.Before(v.at) {
		c.mu.Unlock()
		return v.v, v.ok
	}
	c.mu.Unlock()
	rows, err := s.Store.SeriesRange(node, tsdb.Min1.ID, now.Add(-nowWindow).Unix(), now.Unix()+1, 32)
	sum, n := 0.0, 0
	if err == nil {
		for _, r := range rows {
			var m map[string]tsdb.Agg
			if tsdb.Decode(r.Data, &m) == nil {
				if a, ok := m[metric]; ok {
					sum += a[0]
					n++
				}
			}
		}
	}
	v := curVal{at: now, ok: n >= minNowSamples}
	if v.ok {
		v.v = sum / float64(n)
	}
	c.mu.Lock()
	if len(c.cur) >= cacheMaxNodes*8 {
		c.cur = map[string]curVal{}
	}
	c.cur[k] = v
	c.mu.Unlock()
	return v.v, v.ok
}

// spreadFloor is the smallest variation that counts, per metric family.
func spreadFloor(metric string) float64 {
	switch {
	case metric == "cpu" || strings.HasPrefix(metric, "cpu.") || strings.HasSuffix(metric, ".pct") || strings.HasPrefix(metric, "psi."):
		return 2 // percentage points
	case strings.HasPrefix(metric, "load"):
		return 0.25
	case strings.HasPrefix(metric, "temp."):
		return 2 // °C
	}
	return 0
}

// anomaly evaluates an anomaly rule: firing when the last 15 minutes sit
// more than k robust spreads from the seasonal baseline.
func (s *Server) anomaly(node, metric string, k float64) (bool, string, bool) {
	now := s.now()
	cur, ok := s.current(node, metric, now)
	if !ok {
		return false, "", false
	}
	b, ok := analyze.SeasonalBaseline(s.hourly(node, metric, now), now, spreadFloor(metric))
	if !ok {
		return false, "", false // too little history: no claim either way
	}
	if rel := 0.05 * math.Abs(b.Median); b.Spread < rel {
		b.Spread = rel
	}
	score := b.Score(cur)
	dir := "above"
	if score < 0 {
		dir = "below"
	}
	msg := fmt.Sprintf("%s is %.3g, %.1f× its usual variation %s the typical %.3g for this hour (%s baseline, %d samples)",
		metric, cur, math.Abs(score), dir, b.Median, b.Basis, b.N)
	return math.Abs(score) >= k, msg, true
}

// ---------------------------------------------------------- forecasts

type forecastView struct {
	NodeID   string           `json:"node_id"`
	Hostname string           `json:"hostname"`
	Metric   string           `json:"metric"`
	Label    string           `json:"label"`
	Forecast analyze.Forecast `json:"forecast"`
}

func (s *Server) forecastMetric(node, metric string, now time.Time) analyze.Forecast {
	var pts []analyze.Point
	from := now.Add(-forecastDays * 24 * time.Hour).Unix()
	for _, p := range s.hourly(node, metric, now) {
		if p.TS >= from {
			pts = append(pts, p)
		}
	}
	return analyze.LinearForecast(pts, 100, 5)
}

// forecast evaluates a forecast rule: firing when the central estimate
// reaches 100% within threshold days.
func (s *Server) forecast(node, metric string, days float64) (bool, string, bool) {
	f := s.forecastMetric(node, metric, s.now())
	switch f.Status {
	case "insufficient-data":
		return false, "", false
	case "full":
		return true, metric + " is at 100%", true
	case "ok":
		hi := "no clear upper bound"
		if f.DaysHi != nil {
			hi = fmtDays(*f.DaysHi)
		}
		msg := fmt.Sprintf("%s (%.0f%%, +%.2g points/day) is projected to reach 100%% in about %s (range %s to %s)",
			metric, f.Current, f.PerDay, fmtDays(*f.Days), fmtDays(*f.DaysLo), hi)
		return *f.Days <= days, msg, true
	}
	return false, "", true
}

func fmtDays(d float64) string {
	switch {
	case d < 1:
		return fmt.Sprintf("%.0f hours", math.Max(1, d*24))
	case d < 1.5:
		return "1 day"
	case d > 3650:
		return "over 10 years"
	}
	return fmt.Sprintf("%.0f days", d)
}

func fsLabel(metric string) string {
	switch metric {
	case "mem.pct":
		return "Memory"
	case "swap.pct":
		return "Swap"
	}
	p := strings.TrimSuffix(strings.TrimPrefix(metric, "fs."), ".pct")
	if p == "_" {
		return "Disk /"
	}
	return "Disk " + strings.ReplaceAll(p, "_", "/")
}

// nodeForecasts covers every mounted filesystem plus memory, cached.
func (s *Server) nodeForecasts(node string, now time.Time) []forecastView {
	c := s.series
	c.mu.Lock()
	if e, ok := c.fc[node]; ok && now.Sub(e.at) < forecastTTL && !now.Before(e.at) {
		c.mu.Unlock()
		return e.out
	}
	c.mu.Unlock()
	metrics := []string{"mem.pct"}
	if _, data, err := s.Store.SeriesLatest(node, tsdb.Hour.ID); err == nil && data != nil {
		var m map[string]tsdb.Agg
		if tsdb.Decode(data, &m) == nil {
			var fs []string
			for k := range m {
				if strings.HasPrefix(k, "fs.") && strings.HasSuffix(k, ".pct") {
					fs = append(fs, k)
				}
			}
			sort.Strings(fs)
			if len(fs) > maxForecastFS {
				fs = fs[:maxForecastFS]
			}
			metrics = append(fs, metrics...)
		}
	}
	host := s.hostname(node)
	var out []forecastView
	for _, m := range metrics {
		out = append(out, forecastView{NodeID: node, Hostname: host, Metric: m, Label: fsLabel(m), Forecast: s.forecastMetric(node, m, now)})
	}
	c.mu.Lock()
	if len(c.fc) >= cacheMaxNodes {
		c.fc = map[string]fcEntry{}
	}
	c.fc[node] = fcEntry{now, out}
	c.mu.Unlock()
	return out
}

func (s *Server) handleForecasts(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	nodes, err := s.Store.ListNodes()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	now := s.now()
	out := []forecastView{}
	for _, n := range nodes {
		if n.Status != "active" || !s.can(rc.user, n.ID, "monitor") {
			continue
		}
		out = append(out, s.nodeForecasts(n.ID, now)...)
	}
	// Soonest first; anything without an estimate after.
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Forecast.Days, out[j].Forecast.Days
		switch {
		case a != nil && b != nil:
			return *a < *b
		case a != nil:
			return true
		}
		return false
	})
	writeJSON(w, 200, out)
}
