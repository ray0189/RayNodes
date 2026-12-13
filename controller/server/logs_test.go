package server

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/controller/notify"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

func TestLogIngestDistrustsNode(t *testing.T) {
	s := newTestServer(t)
	oldRate, oldBurst := nodeLogRate, nodeLogBurst
	nodeLogRate, nodeLogBurst = 1, 1000
	defer func() { nodeLogRate, nodeLogBurst = oldRate, oldBurst }()
	a, b := net.Pipe()
	defer a.Close()
	go s.handleLogs(&agentConn{nodeID: "n_flood"}, b)
	now := time.Now()
	send := func(seq uint64, lines []protocol.LogLine) {
		a.SetDeadline(time.Now().Add(10 * time.Second))
		if err := frame.WriteJSON(a, protocol.LogBatch{Seq: seq, AgentNow: now, Lines: lines}); err != nil {
			t.Fatal(err)
		}
		var ack protocol.LogAck
		if err := frame.ReadJSON(a, &ack, 1024); err != nil || ack.Ack != seq {
			t.Fatalf("ack %v %v", ack, err)
		}
	}
	// A node that skips redaction, lies about priority and floods.
	send(1, []protocol.LogLine{
		{TS: now, Priority: 99, Unit: "x\x1b[31m.service", Msg: "token=abcdef123456 Authorization: Bearer zzzzzzzzzzzz"},
		{TS: now.Add(-100 * time.Hour), Priority: 3, Msg: "ancient"},
		{TS: now.Add(time.Hour), Priority: 3, Msg: strings.Repeat("y", 10000)},
	})
	var flood []protocol.LogLine
	for i := 0; i < protocol.MaxLogBatch; i++ {
		flood = append(flood, protocol.LogLine{TS: now, Priority: 3, Msg: "flood"})
	}
	for i := uint64(2); i < 6; i++ { // 2000 lines, burst 1000, refill 1/s
		send(i, flood)
	}
	rows, _ := s.Store.SearchLogs(store.LogQuery{Nodes: []string{"n_flood"}, MaxPrio: 7, Limit: 1000, Text: "abcdef"})
	if len(rows) != 0 {
		t.Fatal("secret stored")
	}
	rows, _ = s.Store.SearchLogs(store.LogQuery{Nodes: []string{"n_flood"}, MaxPrio: 7, Limit: 1000, Text: "REDACTED"})
	if len(rows) != 1 || rows[0].Priority != 6 || strings.ContainsRune(rows[0].Unit, 0x1b) {
		t.Fatalf("%+v", rows)
	}
	if r, _ := s.Store.SearchLogs(store.LogQuery{Nodes: []string{"n_flood"}, MaxPrio: 7, Text: "ancient"}); len(r) != 0 {
		t.Fatal("ancient line stored")
	}
	if r, _ := s.Store.SearchLogs(store.LogQuery{Nodes: []string{"n_flood"}, MaxPrio: 7, Text: "yyyy"}); len(r) != 1 || len(r[0].Msg) > protocol.MaxLogLine+8 || r[0].TS > time.Now().UnixMilli() {
		t.Fatal("long/future line not clamped")
	}
	if r, _ := s.Store.SearchLogs(store.LogQuery{Nodes: []string{"n_flood"}, MaxPrio: 7, Text: "dropped by the rate limit"}); len(r) == 0 {
		t.Fatal("flood not rate-limited")
	}
	// Oversized batch is a protocol violation: the stream is closed.
	frame.WriteJSON(a, protocol.LogBatch{Seq: 99, Lines: make([]protocol.LogLine, protocol.MaxLogBatch+1)})
	var ack protocol.LogAck
	if frame.ReadJSON(a, &ack, 1024) == nil {
		t.Fatal("oversized batch acknowledged")
	}
}

func TestLogRetentionAndQuota(t *testing.T) {
	s := newTestServer(t)
	old := time.Now().Add(-30 * 24 * time.Hour).UnixMilli()
	var rows []store.LogRow
	for i := 0; i < 100; i++ {
		rows = append(rows, store.LogRow{NodeID: "n", TS: old, Priority: 3, Msg: "old"})
	}
	s.Store.InsertLogs(rows)
	s.Store.SetSetting("log_quota_mb", "1")
	big := strings.Repeat("z", 2000)
	rows = rows[:0]
	for i := 0; i < 400; i++ { // ~3.2 MiB by the estimate
		rows = append(rows, store.LogRow{NodeID: "n", TS: time.Now().UnixMilli() + int64(i), Priority: 3, Msg: big})
	}
	s.Store.InsertLogs(rows)
	s.LogRetentionOnce()
	if r, _ := s.Store.SearchLogs(store.LogQuery{Nodes: []string{"n"}, MaxPrio: 7, Text: "old"}); len(r) != 0 {
		t.Fatal("retention not applied")
	}
	if used, _ := s.Store.LogBytes("n"); used > 1<<20 {
		t.Fatalf("quota not enforced: %d", used)
	}
}

func TestContainerEvents(t *testing.T) {
	s := newTestServer(t)
	got := make(chan notify.Event, 4)
	s.alertGroupWait = 0
	s.emitHook = func(e notify.Event) { got <- e }
	n := func(v int) *int { return &v }
	ac := &agentConn{nodeID: "n_x"}
	prev := []containerState{{ID: "a", Name: "web", Restarts: n(0)}, {ID: "b", Name: "leaky", Restarts: n(2)}, {ID: "c", Name: "batch", OOMKills: 1}}
	cur := []containerState{{ID: "a", Name: "web", Restarts: n(1)}, {ID: "b", Name: "leaky", Restarts: n(3), LastExitOOM: true}, {ID: "c", Name: "batch", OOMKills: 2}, {ID: "d", Name: "new", Restarts: n(9)}}
	s.containerEvents(ac, prev, cur)
	kinds := map[string]string{}
	for i := 0; i < 3; i++ {
		select {
		case e := <-got:
			kinds[e.Title] = e.Kind
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d events: %v", i, kinds)
		}
	}
	want := map[string]string{"Container web restarted": "container.restarted", "Container leaky ran out of memory and restarted": "container.oom", "Container batch ran out of memory": "container.oom"}
	for title, kind := range want {
		if kinds[title] != kind {
			t.Fatalf("missing %q: %v", title, kinds)
		}
	}
	select {
	case e := <-got:
		t.Fatalf("unexpected event (new container or unknown counts): %+v", e)
	case <-time.After(300 * time.Millisecond):
	}
	// Unknown restart counts (no Docker policy) never produce events.
	s.containerEvents(ac, []containerState{{ID: "a"}}, []containerState{{ID: "a", Restarts: n(5)}})
	select {
	case e := <-got:
		t.Fatalf("event from unknown baseline: %+v", e)
	case <-time.After(300 * time.Millisecond):
	}
}
