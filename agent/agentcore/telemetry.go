package agentcore

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/raynodes/raynodes/agent/collect"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

// Telemetry collects samples continuously (connected or not), keeps
// unacknowledged samples in a bounded buffer, spools them to disk while the
// controller is unreachable, and delivers them with acknowledgements.
type Telemetry struct {
	c   *Config
	col *collect.Collector

	mu         sync.Mutex
	items      []tItem
	bytes      int
	nextSeq    uint64
	connected  bool
	lastKept   time.Time
	liveUntil  time.Time
	force      bool          // keep the next sample even while thinning
	kick       chan struct{} // request an immediate collection (new session)
	notify     chan struct{}
	spoolPath  string
	spoolBytes int64

	MaxBytes      int           // in-memory/spool cap
	OfflineEvery  time.Duration // thinning while disconnected
	BackfillPause time.Duration // between backlog batches (rate limit)
}

type tItem struct {
	Seq  uint64          `json:"seq"`
	TS   time.Time       `json:"ts"`
	Data json.RawMessage `json:"d"`
}

func NewTelemetry(c *Config) *Telemetry {
	t := &Telemetry{c: c, col: collect.New("/"), notify: make(chan struct{}, 1),
		kick: make(chan struct{}, 1), nextSeq: 1,
		spoolPath: c.path("spool.jsonl"), MaxBytes: 16 << 20, OfflineEvery: 30 * time.Second, BackfillPause: 200 * time.Millisecond}
	if c.OfflineSampleEvery > 0 {
		t.OfflineEvery = c.OfflineSampleEvery
	}
	t.load()
	return t
}

func (t *Telemetry) load() {
	f, err := os.Open(t.spoolPath)
	if err != nil {
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil {
		t.spoolBytes = fi.Size()
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), protocol.MaxMetricsFrame)
	for sc.Scan() {
		var it tItem
		if json.Unmarshal(sc.Bytes(), &it) != nil || len(it.Data) == 0 {
			continue // tolerate a torn last line
		}
		it.Seq = t.nextSeq
		t.nextSeq++
		t.items = append(t.items, it)
		t.bytes += len(it.Data)
	}
	t.trimLocked()
	t.c.Logger.Info("telemetry spool loaded", "samples", len(t.items))
}

func (t *Telemetry) trimLocked() {
	for t.bytes > t.MaxBytes && len(t.items) > 1 {
		t.bytes -= len(t.items[0].Data)
		t.items = t.items[1:]
	}
}

// add stores a sample. While disconnected only one sample per OfflineEvery
// is kept, and kept samples are appended to the on-disk spool.
func (t *Telemetry) add(s collect.Sample) {
	b, err := json.Marshal(s)
	if err != nil || len(b) > protocol.MaxMetricsFrame/4 {
		return
	}
	t.mu.Lock()
	if !t.connected && !t.force {
		if s.TS.Sub(t.lastKept) < t.OfflineEvery {
			t.mu.Unlock()
			return
		}
	}
	t.force = false
	t.lastKept = s.TS
	it := tItem{Seq: t.nextSeq, TS: s.TS, Data: b}
	t.nextSeq++
	t.items = append(t.items, it)
	t.bytes += len(b)
	t.trimLocked()
	if !t.connected {
		t.spoolLocked(it)
	}
	t.mu.Unlock()
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

func (t *Telemetry) spoolLocked(it tItem) {
	if t.spoolBytes > int64(t.MaxBytes) {
		t.rewriteSpoolLocked()
		return
	}
	f, err := os.OpenFile(t.spoolPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(it)
	n, _ := f.Write(append(b, '\n'))
	t.spoolBytes += int64(n)
}

func (t *Telemetry) rewriteSpoolLocked() {
	tmp := t.spoolPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	w := bufio.NewWriter(f)
	var n int64
	for _, it := range t.items {
		b, _ := json.Marshal(it)
		k, _ := w.Write(append(b, '\n'))
		n += int64(k)
	}
	w.Flush()
	f.Close()
	if os.Rename(tmp, t.spoolPath) == nil {
		t.spoolBytes = n
	}
}

func (t *Telemetry) ack(seq uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	i := 0
	for i < len(t.items) && t.items[i].Seq <= seq {
		t.bytes -= len(t.items[i].Data)
		i++
	}
	t.items = t.items[i:]
	if len(t.items) == 0 && t.spoolBytes > 0 {
		os.Remove(t.spoolPath)
		t.spoolBytes = 0
	}
}

func (t *Telemetry) setConnected(v bool) {
	t.mu.Lock()
	t.connected = v
	if !v { // persist whatever is still unacknowledged
		t.rewriteSpoolLocked()
	}
	t.mu.Unlock()
}

func (t *Telemetry) live() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return time.Now().Before(t.liveUntil)
}

// Run collects forever: every second while live mode is requested,
// otherwise at the configured interval.
func (t *Telemetry) Run(ctx context.Context) {
	go func() { // container names/restarts: slow Docker must never delay sampling
		for {
			t.c.refreshContainerInfo(ctx, t.col)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	var last time.Time
	for {
		if t.live() || time.Since(last) >= t.c.MetricsInterval-500*time.Millisecond {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			s := t.col.Collect(cctx)
			cancel()
			last = time.Now()
			t.add(s)
		}
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		case <-t.kick:
			last = time.Time{} // fresh sample right away
		}
	}
}

// batch returns up to MaxBatchSamples pending items, newest first if a
// backlog exists (so the dashboard sees current state immediately), then
// oldest-first backlog. Size is capped well under the frame limit.
func (t *Telemetry) batch() []tItem {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.items) == 0 {
		return nil
	}
	var out []tItem
	size := 0
	for _, it := range t.items {
		if len(out) >= protocol.MaxBatchSamples || size+len(it.Data) > protocol.MaxMetricsFrame*3/4 {
			break
		}
		out = append(out, it)
		size += len(it.Data)
	}
	return out
}

var errNoAck = errors.New("controller did not acknowledge metrics2")

// Send delivers samples on one session until it ends. It returns errNoAck
// when the controller does not speak metrics2 (older controller).
func (t *Telemetry) Send(sess *yamux.Session) error {
	st, err := sess.OpenStream()
	if err != nil {
		return err
	}
	defer st.Close()
	if err := frame.WriteJSON(st, protocol.StreamHeader{Type: protocol.StreamMetrics2}); err != nil {
		return err
	}
	acks := make(chan uint64, 16)
	go func() {
		defer close(acks)
		for {
			var ctl protocol.MetricsCtl
			if err := frame.ReadJSON(st, &ctl, protocol.MaxControlFrame); err != nil {
				return
			}
			if ctl.LiveFor > 0 {
				lf := ctl.LiveFor
				if lf > 120 {
					lf = 120
				}
				t.mu.Lock()
				t.liveUntil = time.Now().Add(time.Duration(lf) * time.Second)
				t.mu.Unlock()
			}
			if ctl.Ack > 0 {
				select {
				case acks <- ctl.Ack:
				default:
				}
			}
		}
	}()
	// The controller should have current data as soon as we connect; this
	// sample also bypasses offline thinning, so the first ack is prompt.
	t.mu.Lock()
	t.force = true
	t.mu.Unlock()
	select {
	case t.kick <- struct{}{}:
	default:
	}
	everAcked := false
	defer t.setConnected(false)
	for {
		items := t.batch()
		if len(items) == 0 {
			select {
			case <-t.notify:
				continue
			case <-sess.CloseChan():
				return errors.New("session closed")
			case <-time.After(30 * time.Second):
				continue
			}
		}
		b := protocol.MetricsBatch{FirstSeq: items[0].Seq, Seq: items[len(items)-1].Seq, AgentNow: time.Now(), Interval: int(t.c.MetricsInterval / time.Second)}
		for _, it := range items {
			b.Samples = append(b.Samples, it.Data)
		}
		st.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := frame.WriteJSON(st, b); err != nil {
			return err
		}
		select {
		case a, ok := <-acks:
			if !ok {
				if !everAcked {
					return errNoAck
				}
				return errors.New("metrics stream closed")
			}
			if !everAcked {
				everAcked = true
				t.setConnected(true)
			}
			t.ack(a)
		case <-time.After(15 * time.Second):
			if !everAcked {
				return errNoAck
			}
			return errors.New("metrics acknowledgement timed out")
		case <-sess.CloseChan():
			return errors.New("session closed")
		}
		if len(items) == protocol.MaxBatchSamples { // backlog: rate-limit backfill
			time.Sleep(t.BackfillPause)
		}
	}
}
