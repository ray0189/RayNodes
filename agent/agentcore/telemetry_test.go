package agentcore

import (
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/collect"
)

func testCfg(t *testing.T) *Config {
	return &Config{StateDir: t.TempDir(), MetricsInterval: 5 * time.Second, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestTelemetrySpoolSurvivesRestartAndAcks(t *testing.T) {
	c := testCfg(t)
	tel := NewTelemetry(c)
	tel.OfflineEvery = 30 * time.Second
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 240; i++ { // 20 min at 5 s while offline
		tel.add(collect.Sample{TS: base.Add(time.Duration(i) * 5 * time.Second)})
	}
	if n := len(tel.items); n != 40 { // thinned to one per 30 s
		t.Fatalf("kept %d, want 40", n)
	}
	if _, err := os.Stat(tel.spoolPath); err != nil {
		t.Fatal("spool not written")
	}
	tel2 := NewTelemetry(c) // agent restart
	if len(tel2.items) != 40 || !tel2.items[0].TS.Equal(tel.items[0].TS) {
		t.Fatalf("reloaded %d", len(tel2.items))
	}
	b := tel2.batch()
	tel2.ack(b[len(b)-1].Seq)
	if len(tel2.items) != 0 {
		t.Fatal("ack did not clear")
	}
	if _, err := os.Stat(tel2.spoolPath); !os.IsNotExist(err) {
		t.Fatal("spool not removed after full ack")
	}
}

func TestTelemetryBoundedMemory(t *testing.T) {
	c := testCfg(t)
	tel := NewTelemetry(c)
	tel.MaxBytes = 50 << 10
	tel.connected = true // no thinning
	big := collect.Sample{Top: make([]collect.Proc, 5)}
	for i := 0; i < 5000; i++ {
		big.TS = time.Now().Add(time.Duration(i) * time.Millisecond)
		tel.add(big)
	}
	if tel.bytes > tel.MaxBytes {
		t.Fatalf("buffer %d > cap %d", tel.bytes, tel.MaxBytes)
	}
	if b := tel.batch(); len(b) > 120 || b[0].Seq == 1 {
		t.Fatal("oldest samples should have been dropped first")
	}
}

func TestTornSpoolLineIgnored(t *testing.T) {
	c := testCfg(t)
	os.WriteFile(c.path("spool.jsonl"), []byte(`{"seq":1,"ts":"2026-01-01T00:00:00Z","d":{"ts":"2026-01-01T00:00:00Z"}}`+"\n"+`{"seq":2,"ts":"20`), 0o600)
	tel := NewTelemetry(c)
	if len(tel.items) != 1 {
		t.Fatalf("%d", len(tel.items))
	}
}

// A new session must get a fresh sample at once even though the agent is
// still in offline (thinning) mode until the first acknowledgement.
func TestForcedSampleBypassesThinning(t *testing.T) {
	c := &Config{StateDir: t.TempDir(), MetricsInterval: time.Minute}
	tel := NewTelemetry(c)
	tel.OfflineEvery = time.Hour
	now := time.Now()
	tel.add(collect.Sample{TS: now})
	tel.add(collect.Sample{TS: now.Add(time.Second)}) // thinned
	if n := len(tel.batch()); n != 1 {
		t.Fatalf("thinning: %d items", n)
	}
	tel.mu.Lock()
	tel.force = true
	tel.mu.Unlock()
	tel.add(collect.Sample{TS: now.Add(2 * time.Second)})
	if n := len(tel.batch()); n != 2 {
		t.Fatalf("forced sample dropped: %d items", n)
	}
}
