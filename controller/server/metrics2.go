package server

import (
	"encoding/json"
	"net"
	"sync"
	"time"

	"github.com/raynodes/raynodes/agent/collect"
	"github.com/raynodes/raynodes/controller/tsdb"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

const (
	maxBackfillAge = 72 * time.Hour
	minSampleGap   = 500 * time.Millisecond
	liveRing       = 180
)

func legacyMetrics(s *collect.Sample, ts time.Time) *protocol.Metrics {
	m := &protocol.Metrics{TS: ts}
	if s.CPU != nil {
		m.CPUPercent = s.CPU.Total
	}
	if s.Mem != nil {
		m.MemUsed, m.MemTotal, m.SwapUsed, m.SwapTotal = s.Mem.Used, s.Mem.Total, s.Mem.SwapUsed, s.Mem.SwapTotal
	}
	for _, mt := range s.Mounts {
		if mt.Path == "/" {
			m.DiskUsed, m.DiskTotal = mt.Used, mt.Total
		}
	}
	if m.DiskTotal == 0 && len(s.Mounts) > 0 {
		m.DiskUsed, m.DiskTotal = s.Mounts[0].Used, s.Mounts[0].Total
	}
	for _, n := range s.Net { // legacy fields were cumulative byte counters; expose rates as best effort
		m.NetRx += uint64(n.RxBps)
		m.NetTx += uint64(n.TxBps)
	}
	if s.Sys != nil {
		m.Load1, m.Uptime = s.Sys.Load1, s.Sys.Uptime
	}
	var max float64
	for _, t := range s.Sensors {
		if t.C > max {
			max = t.C
		}
	}
	for _, g := range s.GPUs {
		if g.TempC != nil && *g.TempC > max {
			max = *g.TempC
		}
	}
	if max > 0 {
		m.MaxTempC = &max
	}
	return m
}

// handleMetrics2 ingests acknowledged sample batches from one node.
func (s *Server) handleMetrics2(ac *agentConn, st net.Conn) {
	var wmu sync.Mutex
	send := func(c protocol.MetricsCtl) error {
		wmu.Lock()
		defer wmu.Unlock()
		st.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return frame.WriteJSON(st, c)
	}
	ac.mu.Lock()
	ac.ctl = send
	live := time.Now().Before(ac.liveUntil)
	ac.mu.Unlock()
	defer func() {
		ac.mu.Lock()
		ac.ctl = nil
		ac.mu.Unlock()
	}()
	if live {
		_ = send(protocol.MetricsCtl{LiveFor: int(time.Until(ac.liveUntil).Seconds()) + 1})
	}
	for {
		st.SetReadDeadline(time.Now().Add(10 * time.Minute))
		var b protocol.MetricsBatch
		if err := frame.ReadJSON(st, &b, protocol.MaxMetricsFrame); err != nil {
			return
		}
		if len(b.Samples) > protocol.MaxBatchSamples {
			return // protocol violation
		}
		s.ingest(ac, &b)
		var ctl protocol.MetricsCtl
		ctl.Ack = b.Seq
		ac.mu.Lock()
		if lu := time.Until(ac.liveUntil); lu > 0 {
			ctl.LiveFor = int(lu.Seconds()) + 1
		}
		ac.mu.Unlock()
		if err := send(ctl); err != nil {
			return
		}
	}
}

func (s *Server) ingest(ac *agentConn, b *protocol.MetricsBatch) {
	now := s.now()
	// Correct agent clock skew using the batch send time; untrusted values
	// are clamped below.
	skew := time.Duration(0)
	if !b.AgentNow.IsZero() {
		skew = now.Sub(b.AgentNow)
	}
	ac.mu.Lock()
	lastSeq := ac.lastSeq
	ac.mu.Unlock()
	var newest *collect.Sample
	var newestTS time.Time
	for i, raw := range b.Samples {
		seq := b.FirstSeq + uint64(i)
		if lastSeq != 0 && seq <= lastSeq {
			continue // replay after a lost acknowledgement (same session)
		}
		var smp collect.Sample
		if json.Unmarshal(raw, &smp) != nil {
			continue
		}
		ts := smp.TS.Add(skew)
		if ts.After(now) {
			ts = now
		}
		if ts.Before(now.Add(-maxBackfillAge)) {
			continue
		}
		vals := tsdb.Flatten(&smp)
		ac.mu.Lock()
		tooFast := !ac.lastTS.IsZero() && ts.After(ac.lastTS) && ts.Sub(ac.lastTS) < minSampleGap
		if !tooFast && ts.After(ac.lastTS) {
			ac.lastTS = ts
		}
		ac.mu.Unlock()
		if tooFast {
			continue // abuse limit: more than 2 samples/s
		}
		if now.Sub(ts) < 10*time.Second {
			ac.mu.Lock()
			ac.live = append(ac.live, liveSample{TS: ts.UnixMilli(), V: vals})
			if len(ac.live) > liveRing {
				ac.live = ac.live[len(ac.live)-liveRing:]
			}
			ac.mu.Unlock()
		}
		bucket := ts.Unix() / tsdb.Raw.Step * tsdb.Raw.Step
		if data, err := tsdb.Encode(vals); err == nil {
			if wrote, _ := s.Store.PutSeries(ac.nodeID, tsdb.Raw.ID, bucket, data); wrote && now.Sub(ts) > 2*time.Minute {
				// late (backfilled) data: recompute affected rollups
				_ = s.Store.MarkSeriesDirty(ac.nodeID, tsdb.Min1.ID, ts.Unix()/60*60)
			}
		}
		if newest == nil || ts.After(newestTS) {
			sm := smp
			newest, newestTS = &sm, ts
		}
	}
	ac.mu.Lock()
	if b.Seq > ac.lastSeq {
		ac.lastSeq = b.Seq
	}
	if newest != nil && now.Sub(newestTS) < time.Minute {
		var prevCtr []containerState
		if ac.sample != nil {
			prevCtr = ctrStates(ac.sample)
		}
		defer s.containerEvents(ac, prevCtr, ctrStates(newest))
		ac.sample = newest
		ac.metrics = legacyMetrics(newest, newestTS)
		store := now.Sub(ac.lastStore) >= 10*time.Second
		if store {
			ac.lastStore = now
		}
		ac.mu.Unlock()
		if store {
			if j, err := json.Marshal(ac.metrics); err == nil {
				_ = s.Store.InsertMetrics(ac.nodeID, now, string(j)) // legacy history (sparklines)
			}
			_ = s.Store.UpdateNodeSeen(ac.nodeID, now, "", "", "", "")
		}
		return
	}
	ac.mu.Unlock()
}

// requestLive asks a node for 1 s samples for the next d.
func (s *Server) requestLive(ac *agentConn, d time.Duration) {
	ac.mu.Lock()
	renew := time.Until(ac.liveUntil) < d/2
	ac.liveUntil = time.Now().Add(d)
	ctl := ac.ctl
	ac.mu.Unlock()
	if renew && ctl != nil {
		go ctl(protocol.MetricsCtl{LiveFor: int(d.Seconds())})
	}
}

func ctrStates(s *collect.Sample) []containerState {
	out := make([]containerState, 0, len(s.Containers))
	for _, c := range s.Containers {
		out = append(out, containerState{ID: c.ID, Name: c.Name, Restarts: c.Restarts, OOMKills: c.OOMKills, LastExitOOM: c.LastExitOOM})
	}
	return out
}
