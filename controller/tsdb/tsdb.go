// Package tsdb turns detailed samples into named series and stores them in
// compressed, downsampled tiers inside the controller's SQLite database.
package tsdb

import (
	"bytes"
	"compress/flate"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"

	"github.com/raynodes/raynodes/agent/collect"
)

const MaxSeries = 512

// Tiers: resolution in seconds and retention in seconds.
type Tier struct {
	ID        int
	Step      int64
	Retention int64
}

var (
	Raw  = Tier{0, 5, 48 * 3600}
	Min1 = Tier{1, 60, 30 * 86400}
	Hour = Tier{2, 3600, 400 * 86400}
)

var unsafeKey = regexp.MustCompile(`[^A-Za-z0-9_*.-]+`)

func key(parts ...string) string {
	for i := range parts {
		// '.' separates key segments, so it is never allowed inside one.
		parts[i] = strings.ReplaceAll(unsafeKey.ReplaceAllString(parts[i], "_"), ".", "_")
		if len(parts[i]) > 48 {
			parts[i] = parts[i][:48]
		}
	}
	return strings.Join(parts, ".")
}

// MaxContainerSeries bounds containers stored per sample (8 series each).
const MaxContainerSeries = 32

// Flatten converts a sample to series values. Unknown/absent sources are
// simply missing. The result is capped at MaxSeries keys.
func Flatten(s *collect.Sample) map[string]float64 {
	m := map[string]float64{}
	put := func(k string, v float64) {
		if len(m) < MaxSeries && !math.IsNaN(v) && !math.IsInf(v, 0) {
			m[k] = v
		}
	}
	pct := func(a, b uint64) float64 {
		if b == 0 {
			return 0
		}
		return float64(a) / float64(b) * 100
	}
	if c := s.CPU; c != nil {
		put("cpu", c.Total)
		put("cpu.user", c.User)
		put("cpu.system", c.System)
		put("cpu.iowait", c.IOWait)
		put("cpu.steal", c.Steal)
	}
	if x := s.Mem; x != nil {
		put("mem.used", float64(x.Used))
		put("mem.total", float64(x.Total))
		put("mem.pct", pct(x.Used, x.Total))
		put("mem.cached", float64(x.Cached))
		put("swap.used", float64(x.SwapUsed))
		put("swap.pct", pct(x.SwapUsed, x.SwapTotal))
	}
	if p := s.PSI; p != nil {
		put("psi.cpu", p.CPUSome)
		put("psi.mem", p.MemSome)
		put("psi.mem_full", p.MemFull)
		put("psi.io", p.IOSome)
		put("psi.io_full", p.IOFull)
	}
	for _, x := range lim(s.Mounts, collect.MaxMounts) {
		k := key("fs", x.Path)
		put(k+".pct", pct(x.Used, x.Total))
		put(k+".used", float64(x.Used))
		put(k+".total", float64(x.Total))
	}
	for _, d := range lim(s.Disks, collect.MaxDisks) {
		k := key("disk", d.Name)
		put(k+".read_bps", d.ReadBps)
		put(k+".write_bps", d.WriteBps)
		put(k+".read_iops", d.ReadIOPS)
		put(k+".write_iops", d.WriteIOP)
		put(k+".util", d.Util)
	}
	for _, n := range lim(s.Net, collect.MaxIfaces) {
		k := key("net", n.Name)
		put(k+".rx_bps", n.RxBps)
		put(k+".tx_bps", n.TxBps)
		put(k+".errs", n.Errs)
		put(k+".drops", n.Drops)
	}
	for _, t := range lim(s.Sensors, collect.MaxSensors) {
		put(key("temp", t.Name), t.C)
	}
	for i, g := range lim(s.GPUs, collect.MaxGPUs) {
		k := fmt.Sprintf("gpu.%d", i)
		put(k+".util", g.Util)
		if g.MemTot > 0 {
			put(k+".mem_pct", pct(g.MemUsed, g.MemTot))
		}
		if g.TempC != nil {
			put(k+".temp", *g.TempC)
		}
		if g.PowerW != nil {
			put(k+".power", *g.PowerW)
		}
	}
	if y := s.Sys; y != nil {
		put("load1", y.Load1)
		put("load5", y.Load5)
		put("load15", y.Load15)
		put("procs", float64(y.Procs))
		put("procs.running", float64(y.ProcsRunning))
		put("procs.blocked", float64(y.ProcsBlocked))
		put("ctxt", y.CtxtPS)
		put("forks", y.ForksPS)
		put("fds", float64(y.FDs))
		put("tcp.estab", float64(y.TCPEstab))
		put("tcp.timewait", float64(y.TCPTimeWait))
		put("oom_kills", float64(y.OOMKills))
	}
	// Containers: bounded count and fields, before per-core series.
	for _, c := range lim(s.Containers, MaxContainerSeries) {
		name := c.Name
		if name == "" {
			name = c.ID
		}
		k := key("ctr", name)
		put(k+".cpu", c.CPU)
		put(k+".mem", float64(c.Mem))
		if c.MemLimit > 0 {
			put(k+".mem_pct", pct(c.Mem, c.MemLimit))
		}
		put(k+".throttled", c.ThrottledPct)
		put(k+".rd_bps", c.ReadBps)
		put(k+".wr_bps", c.WriteBps)
		if c.Restarts != nil {
			put(k+".restarts", float64(*c.Restarts))
		}
		put(k+".oom_kills", float64(c.OOMKills))
	}
	// Per-core series last, so a node with many cores (or a malicious one)
	// cannot crowd out the essential series.
	if c := s.CPU; c != nil {
		for i, v := range c.Cores {
			if i >= collect.MaxCores {
				break
			}
			put(fmt.Sprintf("cpu.core.%d", i), v)
		}
	}
	return m
}

// Agg is avg/min/max of a series over a bucket.
type Agg [3]float64

// Rollup aggregates points into one bucket value per series.
func Rollup(points []map[string]float64) map[string]Agg {
	sum := map[string]float64{}
	n := map[string]int{}
	out := map[string]Agg{}
	for _, p := range points {
		for k, v := range p {
			a, ok := out[k]
			if !ok {
				a = Agg{0, v, v}
			}
			a[1], a[2] = math.Min(a[1], v), math.Max(a[2], v)
			out[k] = a
			sum[k] += v
			n[k]++
		}
	}
	for k, a := range out {
		a[0] = sum[k] / float64(n[k])
		out[k] = a
	}
	return out
}

// RollupAggs aggregates lower-tier aggregates (avg weighted equally per bucket).
func RollupAggs(points []map[string]Agg) map[string]Agg {
	sum := map[string]float64{}
	n := map[string]int{}
	out := map[string]Agg{}
	for _, p := range points {
		for k, v := range p {
			a, ok := out[k]
			if !ok {
				a = Agg{0, v[1], v[2]}
			}
			a[1], a[2] = math.Min(a[1], v[1]), math.Max(a[2], v[2])
			out[k] = a
			sum[k] += v[0]
			n[k]++
		}
	}
	for k, a := range out {
		a[0] = sum[k] / float64(n[k])
		out[k] = a
	}
	return out
}

func Encode(v any) ([]byte, error) {
	j, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, flate.BestSpeed)
	w.Write(j)
	w.Close()
	return b.Bytes(), nil
}

// Decode inflates at most 4 MiB (defence against decompression bombs).
func Decode(data []byte, v any) error {
	r := flate.NewReader(bytes.NewReader(data))
	defer r.Close()
	j, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(j, v)
}

// MatchKeys selects keys by exact name or "prefix.*" pattern (max n).
func MatchKeys(avail map[string]bool, patterns []string, n int) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range patterns {
		if pre, suf, ok := strings.Cut(p, "*"); ok { // "prefix*" or "prefix*suffix"
			for k := range avail {
				if len(k) >= len(pre)+len(suf) && strings.HasPrefix(k, pre) && strings.HasSuffix(k, suf) && !seen[k] && len(out) < n {
					seen[k] = true
					out = append(out, k)
				}
			}
		} else if avail[p] && !seen[p] && len(out) < n {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func lim[T any](xs []T, n int) []T {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}
