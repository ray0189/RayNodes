//go:build scale

package server

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/raynodes/raynodes/controller/store"
)

// go test -tags scale -run TestMonitorListScale ./controller/server
func TestMonitorListScale(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	db := s.Store.DB()
	for i := 1; i <= 200; i++ {
		m := store.Monitor{Name: fmt.Sprint("m", i), Kind: "tcp", Target: "10.0.0.1:80", IntervalSec: 60, TimeoutSec: 5, Enabled: true, Sources: []string{"a", "b"}}
		s.Store.SaveMonitor(&m)
	}
	// 7 days at one result per minute, from 3 locations, for 200 monitors.
	if _, err := db.Exec(`WITH RECURSIVE k(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM k WHERE n < 10079)
		INSERT INTO monitor_results(monitor_id,ts,up,ms,detail,source)
		SELECT m.id, ?-k.n*60, (k.n % 500) != 0, 5, 'connected', src.s
		FROM monitors m, k, (SELECT '' AS s UNION ALL SELECT 'a' UNION ALL SELECT 'b') src`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	db.Exec(`INSERT OR REPLACE INTO monitor_daily SELECT monitor_id, ts/86400, SUM(up), COUNT(*), SUM(ms) FROM monitor_results GROUP BY 1,2`)
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM monitor_results`).Scan(&n)
	ms, _ := s.Store.Monitors()
	start := time.Now()
	for _, m := range ms {
		s.monitorView(m, now)
	}
	d := time.Since(start)
	t.Logf("%d rows, %d monitors: list computed in %v", n, len(ms), d)
	_ = httptest.NewRecorder
	if d > 5*time.Second {
		t.Fatalf("too slow: %v", d)
	}
}
