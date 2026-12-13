package store

import (
	"path/filepath"
	"testing"
)

func TestLogsSearch(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.InsertLogs([]LogRow{
		{NodeID: "a", TS: 1000, Priority: 3, Unit: "nginx.service", Msg: "upstream timed out (110: Connection timed out)"},
		{NodeID: "a", TS: 2000, Priority: 6, Unit: "cron.service", Msg: "session opened"},
		{NodeID: "b", TS: 3000, Priority: 2, Unit: "kernel", Msg: "Out of memory: Killed process 42 (java)"},
		{NodeID: "a", TS: 4000, Priority: 4, Ident: "sshd", Msg: `weird "quoted" 100% _value_`},
	})
	q := func(lq LogQuery) []LogRow {
		r, err := s.SearchLogs(lq)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := q(LogQuery{Nodes: []string{"a", "b"}, MaxPrio: 7, Text: "TIMED OUT"}); len(r) != 1 || r[0].Unit != "nginx.service" {
		t.Fatalf("substring: %+v", r)
	}
	if r := q(LogQuery{Nodes: []string{"a"}, MaxPrio: 7, Text: "Killed"}); len(r) != 0 {
		t.Fatal("returned another node's logs")
	}
	if r := q(LogQuery{Nodes: []string{"a", "b"}, MaxPrio: 4}); len(r) != 3 || r[0].TS != 4000 {
		t.Fatalf("priority/order: %+v", r)
	}
	if r := q(LogQuery{Nodes: []string{"a"}, MaxPrio: 7, Text: `"quoted"`}); len(r) != 1 {
		t.Fatalf("quotes: %+v", r)
	}
	if r := q(LogQuery{Nodes: []string{"a"}, MaxPrio: 7, Text: "%"}); len(r) != 1 {
		t.Fatalf("LIKE wildcard not escaped: %+v", r)
	}
	if r := q(LogQuery{Nodes: []string{"a"}, MaxPrio: 7, Unit: "sshd"}); len(r) != 1 {
		t.Fatalf("unit/ident: %+v", r)
	}
	if r := q(LogQuery{Nodes: nil, MaxPrio: 7}); r != nil {
		t.Fatal("no nodes must mean no rows")
	}
	if n, _ := s.PurgeLogs(2500); n != 2 {
		t.Fatalf("purged %d", n)
	}
	if r := q(LogQuery{Nodes: []string{"a", "b"}, MaxPrio: 7, Text: "timed out"}); len(r) != 0 {
		t.Fatal("FTS index kept a deleted row")
	}
}
