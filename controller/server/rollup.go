package server

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/raynodes/raynodes/controller/tsdb"
	"github.com/raynodes/raynodes/protocol"
)

const defaultSeriesQuotaMB = 256

// RunRollups maintains downsampled tiers, retention and per-node quotas.
func (s *Server) RunRollups(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.RollupOnce(s.now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RollupOnce is exported for tests.
func (s *Server) RollupOnce(now time.Time) {
	nodes, err := s.Store.SeriesNodes()
	if err != nil {
		return
	}
	for _, n := range nodes {
		s.rollTier(n, tsdb.Raw, tsdb.Min1, now, 2*time.Minute)
		s.rollTier(n, tsdb.Min1, tsdb.Hour, now, 10*time.Minute)
		s.enforceQuota(n)
	}
	for _, t := range []tsdb.Tier{tsdb.Raw, tsdb.Min1, tsdb.Hour} {
		_ = s.Store.PurgeSeries(t.ID, now.Unix()-t.Retention)
	}
}

func (s *Server) aggregate(node string, src, dst tsdb.Tier, bucket int64) {
	rows, err := s.Store.SeriesRange(node, src.ID, bucket, bucket+dst.Step, 100000)
	if err != nil || len(rows) == 0 {
		return
	}
	var agg map[string]tsdb.Agg
	if src.ID == tsdb.Raw.ID {
		pts := make([]map[string]float64, 0, len(rows))
		for _, r := range rows {
			var m map[string]float64
			if tsdb.Decode(r.Data, &m) == nil {
				pts = append(pts, m)
			}
		}
		agg = tsdb.Rollup(pts)
	} else {
		pts := make([]map[string]tsdb.Agg, 0, len(rows))
		for _, r := range rows {
			var m map[string]tsdb.Agg
			if tsdb.Decode(r.Data, &m) == nil {
				pts = append(pts, m)
			}
		}
		agg = tsdb.RollupAggs(pts)
	}
	if data, err := tsdb.Encode(agg); err == nil {
		_ = s.Store.ReplaceSeries(node, dst.ID, bucket, data)
	}
}

func (s *Server) rollTier(node string, src, dst tsdb.Tier, now time.Time, lag time.Duration) {
	key := "rollup:" + node + ":" + strconv.Itoa(dst.ID)
	cursor, _ := strconv.ParseInt(s.Store.Setting(key, ""), 10, 64)
	if cursor == 0 {
		first, err := s.Store.SeriesFirst(node, src.ID)
		if err != nil {
			return
		}
		cursor = first/dst.Step*dst.Step - dst.Step
	}
	end := (now.Add(-lag).Unix()/dst.Step)*dst.Step - dst.Step // last complete bucket
	n := 0
	for b := cursor + dst.Step; b <= end && n < 2000; b += dst.Step {
		s.aggregate(node, src, dst, b)
		cursor = b
		n++
	}
	if n > 0 {
		_ = s.Store.SetSetting(key, strconv.FormatInt(cursor, 10))
	}
	// Buckets that received late (backfilled) data after being rolled up.
	dirty, _ := s.Store.TakeSeriesDirty(node, dst.ID, 5000)
	for _, b := range dirty {
		if b <= cursor {
			s.aggregate(node, src, dst, b)
			if dst.ID == tsdb.Min1.ID {
				_ = s.Store.MarkSeriesDirty(node, tsdb.Hour.ID, b/3600*3600)
			}
		} else {
			_ = s.Store.MarkSeriesDirty(node, dst.ID, b) // not yet rolled: keep for later
		}
	}
}

func (s *Server) enforceQuota(node string) {
	mb, _ := strconv.Atoi(s.Store.Setting("series_quota_mb", ""))
	if mb <= 0 {
		mb = defaultSeriesQuotaMB
	}
	limit := int64(mb) << 20
	for _, tier := range []int{tsdb.Raw.ID, tsdb.Min1.ID, tsdb.Hour.ID} {
		for i := 0; i < 50; i++ {
			used, err := s.Store.SeriesBytes(node)
			if err != nil || used <= limit {
				return
			}
			first, err := s.Store.SeriesFirst(node, tier)
			if err != nil {
				break // tier empty
			}
			_ = first
			_ = s.Store.TrimSeriesOldest(node, tier, 500)
		}
	}
}

// ---- API

func tierFor(rangeSec int64) tsdb.Tier {
	switch {
	case rangeSec <= 6*3600:
		return tsdb.Raw
	case rangeSec <= 8*86400:
		return tsdb.Min1
	}
	return tsdb.Hour
}

func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	id := r.PathValue("id")
	if !s.can(rc.user, id, protocol.CapMonitor) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	q := r.URL.Query()
	rng, _ := strconv.ParseInt(q.Get("range"), 10, 64)
	if rng < 60 || rng > 400*86400 {
		rng = 3600
	}
	to := s.now().Unix()
	from := to - rng
	tier := tierFor(rng)
	rows, err := s.Store.SeriesRange(id, tier.ID, from, to+1, 20000)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	patterns := strings.Split(q.Get("keys"), ",")
	if len(patterns) > 32 {
		patterns = patterns[:32]
	}
	type out struct {
		Tier   string                `json:"tier"`
		Step   int64                 `json:"step"`
		TS     []int64               `json:"ts"`
		Series map[string][]*float64 `json:"series"`
		Max    map[string][]*float64 `json:"max,omitempty"`
	}
	o := out{Tier: []string{"raw", "1m", "1h"}[tier.ID], Step: tier.Step, TS: []int64{}, Series: map[string][]*float64{}}
	decoded := make([]map[string]tsdb.Agg, 0, len(rows))
	avail := map[string]bool{}
	for _, row := range rows {
		m := map[string]tsdb.Agg{}
		if tier.ID == tsdb.Raw.ID {
			var raw map[string]float64
			if tsdb.Decode(row.Data, &raw) != nil {
				continue
			}
			for k, v := range raw {
				m[k] = tsdb.Agg{v, v, v}
			}
		} else if tsdb.Decode(row.Data, &m) != nil {
			continue
		}
		for k := range m {
			avail[k] = true
		}
		o.TS = append(o.TS, row.TS)
		decoded = append(decoded, m)
	}
	keys := tsdb.MatchKeys(avail, patterns, 64)
	sort.Strings(keys)
	if tier.ID != tsdb.Raw.ID {
		o.Max = map[string][]*float64{}
	}
	for _, k := range keys {
		vs := make([]*float64, len(decoded))
		var mx []*float64
		if o.Max != nil {
			mx = make([]*float64, len(decoded))
		}
		for i, m := range decoded {
			if a, ok := m[k]; ok {
				v, x := a[0], a[2]
				vs[i] = &v
				if mx != nil {
					mx[i] = &x
				}
			}
		}
		o.Series[k] = vs
		if mx != nil {
			o.Max[k] = mx
		}
	}
	writeJSON(w, 200, o)
}

func (s *Server) handleSeriesKeys(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	id := r.PathValue("id")
	if !s.can(rc.user, id, protocol.CapMonitor) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	keys := []string{}
	if _, data, err := s.Store.SeriesLatest(id, tsdb.Raw.ID); err == nil {
		var m map[string]float64
		if tsdb.Decode(data, &m) == nil {
			for k := range m {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	ac := s.hub.get(id)
	var sample any
	if ac != nil {
		ac.mu.Lock()
		if ac.sample != nil {
			sample = ac.sample
		}
		ac.mu.Unlock()
	}
	writeJSON(w, 200, map[string]any{"keys": keys, "sample": sample})
}

// handleLive returns 1 s samples newer than ?since (ms) and keeps live mode
// on for this node while the page polls.
func (s *Server) handleLive(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	id := r.PathValue("id")
	if !s.can(rc.user, id, protocol.CapMonitor) {
		writeErr(w, 403, "insufficient permissions for this node")
		return
	}
	ac := s.hub.get(id)
	if ac == nil {
		writeJSON(w, 200, map[string]any{"online": false, "samples": []liveSample{}})
		return
	}
	s.requestLive(ac, 60*time.Second)
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	ac.mu.Lock()
	out := []liveSample{}
	for _, l := range ac.live {
		if l.TS > since {
			out = append(out, l)
		}
	}
	supported := ac.ctl != nil
	ac.mu.Unlock()
	writeJSON(w, 200, map[string]any{"online": true, "supported": supported, "samples": out})
}
