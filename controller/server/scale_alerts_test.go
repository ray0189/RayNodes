//go:build scale

package server

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/controller/tsdb"
)

// 100 devices with 29 days of hourly history (about 60 series each, a
// realistic sample), two anomaly rules and a forecast rule on every device.
func TestAnomalyEvalScale(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	const nodes = 100
	for i := 0; i < nodes; i++ {
		id := fmt.Sprintf("n%03d", i)
		s.Store.CreateNode(&store.Node{ID: id, Hostname: id, PublicKey: []byte(id), CreatedAt: now})
		s.hub.m[id] = &agentConn{nodeID: id}
		tx, _ := s.Store.DB().Begin()
		for h := 29 * 24; h >= 1; h-- {
			m := map[string]tsdb.Agg{}
			for k := 0; k < 60; k++ {
				v := float64((h*7+k*13)%50) + 10
				m[fmt.Sprintf("x.k%02d", k)] = tsdb.Agg{v, v, v}
			}
			m["cpu"] = tsdb.Agg{float64(h % 40), 0, 0}
			m["load1"] = tsdb.Agg{float64(h%8) / 4, 0, 0}
			m["fs._.pct"] = tsdb.Agg{40 + float64(29*24-h)/48, 0, 0}
			data, _ := tsdb.Encode(m)
			tx.Exec(`INSERT INTO series(node_id,tier,ts,data) VALUES(?,?,?,?)`, id, tsdb.Hour.ID, now.Add(-time.Duration(h)*time.Hour).Unix()/3600*3600, data)
		}
		for mnt := 1; mnt <= 15; mnt++ {
			data, _ := tsdb.Encode(map[string]tsdb.Agg{"cpu": {20, 20, 20}, "load1": {1, 1, 1}})
			tx.Exec(`INSERT INTO series(node_id,tier,ts,data) VALUES(?,?,?,?)`, id, tsdb.Min1.ID, now.Add(-time.Duration(mnt)*time.Minute).Unix()/60*60, data)
		}
		tx.Commit()
	}
	for _, r := range []store.AlertRule{
		{Name: "CPU unusual", Kind: "anomaly", Metric: "cpu", Threshold: 4, NodeID: "*", Enabled: true},
		{Name: "Load unusual", Kind: "anomaly", Metric: "load1", Threshold: 4, NodeID: "*", Enabled: true},
		{Name: "Disk filling", Kind: "forecast", Metric: "fs._.pct", Threshold: 30, NodeID: "*", Enabled: true},
	} {
		r := r
		s.Store.SaveAlertRule(&r)
	}
	s.alertGroupWait = 0
	pending, open := map[alertKey]time.Time{}, map[alertKey]int64{}
	var ms runtime.MemStats
	t0 := time.Now()
	s.evalAlerts(pending, open)
	cold := time.Since(t0)
	t1 := time.Now()
	s.evalAlerts(pending, open)
	warm := time.Since(t1)
	runtime.GC()
	runtime.ReadMemStats(&ms)
	t.Logf("%d devices: cold evaluation %v (one history read per device per hour), warm %v, heap %d MB, open alerts %d",
		nodes, cold, warm, ms.HeapAlloc>>20, len(open))
	if warm > 2*time.Second || cold > 60*time.Second {
		t.Fatalf("too slow: cold %v warm %v", cold, warm)
	}
}
