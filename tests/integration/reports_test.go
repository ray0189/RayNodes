package integration

import (
	"context"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/raynodes/raynodes/agent/ops"
)

func TestFleetReportCSV(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.node(ctx, "db-1", ops.Policy{})
	e.node(ctx, "web-1", ops.Policy{})
	var rows []struct {
		Hostname string
		Online   bool
	}
	if c := e.call("GET", "/api/reports/fleet", nil, &rows); c != 200 || len(rows) != 2 || !rows[1].Online {
		t.Fatalf("%d %+v", c, rows)
	}
	c, b := e.raw("GET", "/api/reports/fleet?format=csv", nil, nil)
	if c != 200 {
		t.Fatal(c)
	}
	recs, err := csv.NewReader(strings.NewReader(string(b))).ReadAll()
	if err != nil || len(recs) != 3 || recs[0][0] != "hostname" {
		t.Fatalf("%v %q", err, b)
	}
	if recs[1][0] != "db-1" || recs[2][0] != "web-1" || recs[1][3] != "true" {
		t.Fatalf("%q", recs)
	}
}
