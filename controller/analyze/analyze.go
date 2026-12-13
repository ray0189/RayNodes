// Package analyze holds the deterministic statistics behind anomaly alerts
// and capacity forecasts. Everything here is a pure function of its input:
// no randomness, no learned state, so a result can always be explained and
// reproduced from the stored series.
package analyze

import (
	"math"
	"sort"
	"time"
)

// Point is one value at a Unix time (seconds).
type Point struct {
	TS int64
	V  float64
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// ------------------------------------------------------------ baselines

// Baseline describes what a metric usually looks like at a given time.
type Baseline struct {
	Median float64 `json:"median"`
	Spread float64 `json:"spread"` // robust standard deviation (1.4826 × MAD), floored
	N      int     `json:"samples"`
	Basis  string  `json:"basis"` // "hour-of-week" or "hour-of-day"
}

// Minimum history before a baseline is trusted.
const (
	MinWeeks = 3 // hour-of-week needs this many distinct weeks
	MinDays  = 7 // hour-of-day fallback needs this many distinct days
)

// SeasonalBaseline builds a baseline for time at from hourly points (TS at
// the start of each hour, UTC). It prefers the same hour on the same weekday
// in earlier weeks and falls back to the same hour on earlier days. The hour
// either side is included, which absorbs daylight-saving shifts. The two hours
// before at are excluded so an ongoing anomaly cannot become its own baseline.
// floor is the smallest spread allowed, so a flat history does not turn
// every small wobble into an anomaly. ok is false with too little history.
func SeasonalBaseline(hourly []Point, at time.Time, floor float64) (b Baseline, ok bool) {
	at = at.UTC()
	cut := at.Truncate(time.Hour).Add(-2 * time.Hour).Unix()
	wd, hr := at.Weekday(), at.Hour()
	near := func(h int) bool {
		d := (h - hr + 24) % 24
		return d == 0 || d == 1 || d == 23
	}
	var week, day []float64
	weeks, days := map[int64]bool{}, map[int64]bool{}
	for _, p := range hourly {
		if p.TS >= cut || math.IsNaN(p.V) {
			continue
		}
		t := time.Unix(p.TS, 0).UTC()
		if !near(t.Hour()) {
			continue
		}
		// Shift the neighbouring hours onto at's hour, so the hour either
		// side of midnight still counts as the same day.
		delta := (hr-t.Hour()+36)%24 - 12 // -1, 0 or +1
		rel := t.Add(time.Duration(delta) * time.Hour)
		dayN := rel.Unix() / 86400
		day = append(day, p.V)
		days[dayN] = true
		if rel.Weekday() == wd {
			week = append(week, p.V)
			weeks[dayN] = true
		}
	}
	var xs []float64
	switch {
	case len(weeks) >= MinWeeks:
		xs, b.Basis = week, "hour-of-week"
	case len(days) >= MinDays:
		xs, b.Basis = day, "hour-of-day"
	default:
		return b, false
	}
	b.N = len(xs)
	b.Median = median(xs)
	dev := make([]float64, len(xs))
	for i, x := range xs {
		dev[i] = math.Abs(x - b.Median)
	}
	b.Spread = math.Max(1.4826*median(dev), floor)
	return b, true
}

// Score is how many spreads v lies from the baseline (signed).
func (b Baseline) Score(v float64) float64 {
	if b.Spread <= 0 {
		return 0
	}
	return (v - b.Median) / b.Spread
}

// ------------------------------------------------------------ forecasts

// Forecast is a linear capacity projection with an uncertainty range.
type Forecast struct {
	Status   string   `json:"status"` // ok, insufficient-data, no-trend, decreasing, full
	Explain  string   `json:"explain"`
	Current  float64  `json:"current"`
	Limit    float64  `json:"limit"`
	PerDay   float64  `json:"per_day"`    // central growth per day
	PerDayLo float64  `json:"per_day_lo"` // 90% interval for the slope
	PerDayHi float64  `json:"per_day_hi"`
	Days     *float64 `json:"days,omitempty"`     // central estimate until Limit
	DaysLo   *float64 `json:"days_lo,omitempty"`  // soonest plausible
	DaysHi   *float64 `json:"days_hi,omitempty"`  // latest plausible; nil = no upper bound
	Points   int      `json:"points"`
	SpanDays float64  `json:"span_days"`
	Since    int64    `json:"since"` // first point used
}

// Forecast requirements: at least this much clean history.
const (
	MinForecastSpan   = 3 * 24 * time.Hour
	MinForecastPoints = 48
	maxSenPoints      = 240
)

// LinearForecast projects when hourly points reach limit. It uses the
// Theil–Sen estimator (the median of pairwise slopes), which ignores
// short spikes, and its standard rank-based 90% interval. The interval
// assumes independent errors; real usage is autocorrelated, so the range is
// a lower bound on the true uncertainty and is reported as such.
// History before the last sharp drop (a cleanup or resize) is ignored:
// dropAt is the fall between consecutive points that counts as one.
func LinearForecast(hourly []Point, limit, dropAt float64) Forecast {
	f := Forecast{Limit: limit}
	pts := make([]Point, 0, len(hourly))
	for _, p := range hourly {
		if !math.IsNaN(p.V) && !math.IsInf(p.V, 0) {
			pts = append(pts, p)
		}
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].TS < pts[j].TS })
	start := 0
	for i := 1; i < len(pts); i++ {
		if pts[i-1].V-pts[i].V >= dropAt {
			start = i
		}
	}
	dropped := start > 0
	pts = pts[start:]
	f.Points = len(pts)
	if len(pts) > 0 {
		f.Since = pts[0].TS
		f.SpanDays = float64(pts[len(pts)-1].TS-pts[0].TS) / 86400
		last := pts[len(pts)-max(1, min(3, len(pts))):]
		for _, p := range last {
			f.Current += p.V
		}
		f.Current /= float64(len(last))
	}
	if len(pts) < MinForecastPoints || f.SpanDays*24*float64(time.Hour) < float64(MinForecastSpan) {
		f.Status = "insufficient-data"
		f.Explain = "Needs at least 3 days of hourly history"
		if dropped {
			f.Explain += " since usage last dropped sharply"
		}
		f.Explain += "."
		return f
	}
	if f.Current >= limit {
		f.Status, f.Explain = "full", "Already at the limit."
		z := 0.0
		f.Days, f.DaysLo = &z, &z
		return f
	}
	// Even subsample keeps the pairwise step bounded (≤ 28,680 pairs).
	if len(pts) > maxSenPoints {
		sub := make([]Point, maxSenPoints)
		for i := range sub {
			sub[i] = pts[i*(len(pts)-1)/(maxSenPoints-1)]
		}
		pts = sub
	}
	n := len(pts)
	slopes := make([]float64, 0, n*(n-1)/2)
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			if dt := pts[j].TS - pts[i].TS; dt > 0 {
				slopes = append(slopes, (pts[j].V-pts[i].V)/float64(dt)*86400)
			}
		}
	}
	sort.Float64s(slopes)
	N := float64(len(slopes))
	f.PerDay = median(slopes)
	// Sen (1968): C = z·sqrt(n(n−1)(2n+5)/18), bounds at ranks (N∓C)/2.
	c := 1.645 * math.Sqrt(float64(n*(n-1)*(2*n+5))/18)
	lo := int(math.Floor((N - c) / 2))
	hi := int(math.Ceil((N+c)/2)) - 1
	lo = max(0, min(lo, len(slopes)-1))
	hi = max(0, min(hi, len(slopes)-1))
	f.PerDayLo, f.PerDayHi = slopes[lo], slopes[hi]
	switch {
	case f.PerDayHi <= 0:
		f.Status, f.Explain = "decreasing", "Usage is flat or falling."
		return f
	case f.PerDayLo <= 0:
		f.Status, f.Explain = "no-trend", "No clear growth: the data is consistent with no increase."
		return f
	}
	room := limit - f.Current
	d, dlo, dhi := room/f.PerDay, room/f.PerDayHi, room/f.PerDayLo
	f.Days, f.DaysLo, f.DaysHi = &d, &dlo, &dhi
	f.Status = "ok"
	f.Explain = "Straight-line trend (Theil–Sen) over the period shown; assumes the recent growth rate continues."
	return f
}
