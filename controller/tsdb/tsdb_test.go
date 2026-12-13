package tsdb

import (
	"strings"
	"testing"

	"github.com/raynodes/raynodes/agent/collect"
)

func TestFlattenAndCaps(t *testing.T) {
	s := &collect.Sample{CPU: &collect.CPU{Total: 50, Cores: make([]float64, 600)}, Mem: &collect.Mem{Used: 1, Total: 4},
		Mounts: []collect.Mount{{Path: "/mnt/my disk;rm", Total: 10, Used: 5}}}
	m := Flatten(s)
	if len(m) > MaxSeries || m["cpu"] != 50 || m["mem.pct"] != 25 {
		t.Fatalf("%d %v", len(m), m["mem.pct"])
	}
	for k := range m {
		if strings.ContainsAny(k, " ;") {
			t.Fatalf("unsafe key %q", k)
		}
	}
}

func TestRollupAndEncode(t *testing.T) {
	r := Rollup([]map[string]float64{{"cpu": 10}, {"cpu": 30}, {"cpu": 20, "x": 1}})
	if r["cpu"] != (Agg{20, 10, 30}) || r["x"] != (Agg{1, 1, 1}) {
		t.Fatal(r)
	}
	h := RollupAggs([]map[string]Agg{{"cpu": {20, 10, 30}}, {"cpu": {40, 5, 50}}})
	if h["cpu"] != (Agg{30, 5, 50}) {
		t.Fatal(h)
	}
	b, _ := Encode(r)
	var back map[string]Agg
	if err := Decode(b, &back); err != nil || back["cpu"] != r["cpu"] {
		t.Fatal(err, back)
	}
}

func TestMatchKeys(t *testing.T) {
	av := map[string]bool{"cpu": true, "cpu.core.0": true, "cpu.core.1": true, "mem.pct": true}
	got := MatchKeys(av, []string{"cpu.core.*", "mem.pct", "nope"}, 2)
	if len(got) != 2 {
		t.Fatal(got)
	}
}
