package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/collect"
	"github.com/raynodes/raynodes/controller/tsdb"
	"github.com/raynodes/raynodes/protocol"
)

func newTestServer(t *testing.T) *Server {
	s, err := New(Config{DataDir: t.TempDir(), PublicOrigin: "https://x.example"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Store.Close() })
	return s
}

func batch(seq uint64, agentNow time.Time, ts ...time.Time) *protocol.MetricsBatch {
	b := &protocol.MetricsBatch{FirstSeq: seq, Seq: seq + uint64(len(ts)) - 1, AgentNow: agentNow}
	for _, x := range ts {
		j, _ := json.Marshal(collect.Sample{TS: x, CPU: &collect.CPU{Total: 42}})
		b.Samples = append(b.Samples, j)
	}
	return b
}

func rows(t *testing.T, s *Server, node string) []int64 {
	rs, err := s.Store.SeriesRange(node, tsdb.Raw.ID, 0, 1<<62, 100000)
	if err != nil {
		t.Fatal(err)
	}
	var out []int64
	for _, r := range rs {
		out = append(out, r.TS)
	}
	return out
}

func TestIngestAbuseLimits(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	ac := &agentConn{nodeID: "n_test"}

	// Agent clock 1 h fast: timestamps are corrected by skew, never in the future.
	s.ingest(ac, batch(1, now.Add(time.Hour), now.Add(time.Hour)))
	r := rows(t, s, "n_test")
	if len(r) != 1 || r[0] > now.Unix()+1 {
		t.Fatalf("future sample stored: %v (now %d)", r, now.Unix())
	}
	// Data older than 72 h is dropped.
	s.ingest(ac, batch(2, now, now.Add(-80*time.Hour)))
	if len(rows(t, s, "n_test")) != 1 {
		t.Fatal("ancient sample accepted")
	}
	// Flood: 100 samples within one second keep at most a few points.
	var flood []time.Time
	for i := 0; i < 100; i++ {
		flood = append(flood, now.Add(10*time.Second+time.Duration(i)*10*time.Millisecond))
	}
	ac2 := &agentConn{nodeID: "n_flood"}
	s.ingest(ac2, batch(1, now.Add(11*time.Second), flood...))
	if n := len(rows(t, s, "n_flood")); n > 2 {
		t.Fatalf("flood stored %d rows", n)
	}
	// Replayed batch (lost ack) is not ingested twice into the live ring.
	ac3 := &agentConn{nodeID: "n_replay"}
	b := batch(1, now, now.Add(-2*time.Second), now.Add(-1*time.Second))
	s.ingest(ac3, b)
	s.ingest(ac3, b)
	if len(ac3.live) != 2 {
		t.Fatalf("live ring has %d entries after replay", len(ac3.live))
	}
	// Oversized key sets are capped.
	big := collect.Sample{TS: now, CPU: &collect.CPU{Cores: make([]float64, 5000)}, Mounts: make([]collect.Mount, 5000)}
	if n := len(tsdb.Flatten(&big)); n > tsdb.MaxSeries {
		t.Fatalf("%d series", n)
	}
}

func TestQuotaPrunesOldestRaw(t *testing.T) {
	s := newTestServer(t)
	s.Store.SetSetting("series_quota_mb", "1")
	junk := make([]byte, 64<<10)
	for i := 0; i < 40; i++ { // 2.5 MiB
		s.Store.PutSeries("n_q", tsdb.Raw.ID, int64(1000+i*5), junk)
	}
	s.enforceQuota("n_q")
	used, _ := s.Store.SeriesBytes("n_q")
	first, _ := s.Store.SeriesFirst("n_q", tsdb.Raw.ID)
	if used > 1<<20 && first == 1000 {
		t.Fatalf("quota not enforced: %d bytes, first %d", used, first)
	}
}
