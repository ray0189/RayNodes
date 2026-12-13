package analyze

import (
	"math"
	"testing"
	"time"
)

// A daily pattern: busy (60) from 09:00 to 17:00 UTC, quiet (10) otherwise,
// with small deterministic noise.
func daily(days int, end time.Time) []Point {
	var out []Point
	start := end.Add(-time.Duration(days) * 24 * time.Hour).Truncate(time.Hour)
	for t := start; t.Before(end); t = t.Add(time.Hour) {
		v := 10.0
		if h := t.UTC().Hour(); h >= 9 && h < 17 {
			v = 60
		}
		v += float64((t.Unix()/3600)%5) - 2 // -2..+2
		out = append(out, Point{t.Unix(), v})
	}
	return out
}

func TestSeasonalBaseline(t *testing.T) {
	now := time.Date(2026, 12, 9, 14, 20, 0, 0, time.UTC) // Wednesday 14:20
	if _, ok := SeasonalBaseline(daily(5, now), now, 1); ok {
		t.Fatal("5 days of history must not produce a baseline")
	}
	b, ok := SeasonalBaseline(daily(10, now), now, 1)
	if !ok || b.Basis != "hour-of-day" {
		t.Fatalf("10 days: %+v %v", b, ok)
	}
	b, ok = SeasonalBaseline(daily(28, now), now, 1)
	if !ok || b.Basis != "hour-of-week" || b.N < 9 {
		t.Fatalf("28 days: %+v %v", b, ok)
	}
	if math.Abs(b.Median-60) > 2 {
		t.Fatalf("busy-hour median %v", b.Median)
	}
	// 60% at 14:00 is normal; 95% is not; 10% (quiet-hour level) is also unusual.
	if s := b.Score(61); math.Abs(s) > 2 {
		t.Fatalf("normal value scored %v", s)
	}
	if s := b.Score(95); s < 6 {
		t.Fatalf("spike scored %v", s)
	}
	if s := b.Score(10); s > -6 {
		t.Fatalf("drop scored %v", s)
	}
	// At 03:00 the same 60% is the anomaly.
	night := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	nb, _ := SeasonalBaseline(daily(28, now), night, 1)
	if nb.Score(60) < 6 {
		t.Fatalf("busy value at night scored %v (%+v)", nb.Score(60), nb)
	}
	// Midnight wraps: 00:xx uses 23:00 and 01:00 neighbours of the same day.
	mid := time.Date(2026, 12, 9, 0, 10, 0, 0, time.UTC)
	if mb, ok := SeasonalBaseline(daily(28, now), mid, 1); !ok || mb.Basis != "hour-of-week" {
		t.Fatalf("midnight: %+v %v", mb, ok)
	}
	// The current anomaly must not feed its own baseline.
	h := daily(28, now)
	for i := len(h) - 2; i < len(h); i++ {
		h[i].V = 500
	}
	if b2, _ := SeasonalBaseline(h, now, 1); b2.Median != b.Median {
		t.Fatalf("recent points leaked into baseline: %v vs %v", b2.Median, b.Median)
	}
	// Flat history: the floor stops tiny changes from looking extreme.
	var flat []Point
	for _, p := range daily(28, now) {
		flat = append(flat, Point{p.TS, 20})
	}
	fb, _ := SeasonalBaseline(flat, now, 2)
	if fb.Spread != 2 || fb.Score(21) > 1 {
		t.Fatalf("flat: %+v", fb)
	}
}

func hourly(days float64, start, perDay, noise float64) []Point {
	var out []Point
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Unix()
	for i := 0; i < int(days*24); i++ {
		v := start + perDay*float64(i)/24 + noise*math.Sin(float64(i)*2*math.Pi/24)
		out = append(out, Point{t0 + int64(i)*3600, v})
	}
	return out
}

func TestLinearForecast(t *testing.T) {
	f := LinearForecast(hourly(2, 50, 2, 1), 100, 5)
	if f.Status != "insufficient-data" || f.Days != nil {
		t.Fatalf("2 days: %+v", f)
	}
	f = LinearForecast(hourly(14, 50, 2, 1), 100, 5)
	if f.Status != "ok" || f.Days == nil {
		t.Fatalf("growth: %+v", f)
	}
	// 50 + 2/day for 14 days → about 78 now, 22 points of room → about 11 days.
	if math.Abs(*f.Days-11) > 1 || *f.DaysLo > *f.Days || *f.DaysHi < *f.Days {
		t.Fatalf("eta %v (%v–%v)", *f.Days, *f.DaysLo, *f.DaysHi)
	}
	if math.Abs(f.PerDay-2) > 0.2 {
		t.Fatalf("slope %v", f.PerDay)
	}
	// Flat with daily swings: no trend is claimed.
	f = LinearForecast(hourly(14, 50, 0, 5), 100, 50)
	if f.Status != "no-trend" && f.Status != "decreasing" || f.Days != nil {
		t.Fatalf("flat: %+v", f)
	}
	f = LinearForecast(hourly(14, 90, -1, 0.5), 100, 5)
	if f.Status != "decreasing" {
		t.Fatalf("falling: %+v", f)
	}
	// A cleanup on day 12 resets the history: only 2 days remain.
	h := hourly(14, 50, 2, 0.5)
	for i := 12 * 24; i < len(h); i++ {
		h[i].V -= 30
	}
	if f = LinearForecast(h, 100, 5); f.Status != "insufficient-data" {
		t.Fatalf("after cleanup: %+v", f)
	}
	// A single spike does not bend a robust fit.
	h = hourly(14, 50, 1, 0)
	h[100].V = 99
	if f = LinearForecast(h, 100, 5); math.Abs(f.PerDay-1) > 0.05 {
		t.Fatalf("spike moved slope to %v", f.PerDay)
	}
	full := hourly(5, 100, 0, 0)
	if f = LinearForecast(full, 100, 5); f.Status != "full" {
		t.Fatalf("full: %+v", f)
	}
	// Bounded work on long histories.
	if f = LinearForecast(hourly(400, 10, 0.1, 1), 100, 5); f.Status != "ok" {
		t.Fatalf("400 days: %+v", f)
	}
}
