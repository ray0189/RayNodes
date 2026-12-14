package ops

import (
	"strings"
	"testing"
)

func TestParseMdstat(t *testing.T) {
	// Formats from real kernels: healthy RAID1, degraded RAID5 with a
	// failed member, RAID1 recovering, an inactive array.
	in := `Personalities : [raid1] [raid6] [raid5] [raid4] [linear]
md0 : active raid1 sdb1[1] sda1[0]
      1046528 blocks super 1.2 [2/2] [UU]

md1 : active raid5 sde1[3](F) sdd1[1] sdc1[0]
      2093056 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]

md2 : active raid1 sdg1[2] sdf1[0]
      1046528 blocks super 1.2 [2/1] [U_]
      [=====>...............]  recovery = 27.5% (288384/1046528) finish=0.1min speed=96128K/sec

md127 : inactive sdh1[0](S)
      1046528 blocks super 1.2

unused devices: <none>
`
	got := parseMdstat(strings.NewReader(in))
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	want := []struct{ name, health, level string }{{"md0", "ok", "raid1"}, {"md1", "degraded", "raid5"}, {"md2", "rebuilding", "raid1"}, {"md127", "failed", ""}}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.Health != w.health || g.Level != w.level {
			t.Errorf("%d: %+v", i, g)
		}
	}
	if got[0].Size != 1046528*1024 || len(got[0].Devices) != 2 {
		t.Errorf("%+v", got[0])
	}
	if len(got[1].Failed) != 1 || got[1].Failed[0] != "sde1" {
		t.Errorf("%+v", got[1])
	}
	if got[2].Progress != 27.5 {
		t.Errorf("%+v", got[2])
	}
}

func TestParseZpoolAndLVM(t *testing.T) {
	z := parseZpoolList("tank\t1000\t400\tONLINE\nbackup\t2000\t100\tDEGRADED\nold\t0\t0\tFAULTED\n")
	if len(z) != 3 || z[0].Health != "ok" || z[1].Health != "degraded" || z[2].Health != "failed" || z[0].Used != 400 {
		t.Fatalf("%+v", z)
	}
	vg := parseVgs(`{"report":[{"vg":[{"vg_name":"ubuntu-vg","vg_size":"100","vg_free":"20","vg_attr":"wz--n-","pv_count":"1","missing_pv_count":"0"},
		{"vg_name":"data","vg_size":"200","vg_free":"0","vg_attr":"wz-pn-","pv_count":"2","missing_pv_count":"1"}]}]}`)
	if len(vg) != 2 || vg[0].Health != "ok" || vg[0].Used != 80 || vg[1].Health != "degraded" {
		t.Fatalf("%+v", vg)
	}
	lv := parseLvs(`{"report":[{"lv":[{"lv_name":"root","vg_name":"ubuntu-vg","lv_size":"80","lv_attr":"-wi-ao----","data_percent":"","metadata_percent":"","lv_health_status":"","sync_percent":""},
		{"lv_name":"pool","vg_name":"data","lv_size":"100","lv_attr":"twi-aotz--","data_percent":"95.10","metadata_percent":"12.00","lv_health_status":"","sync_percent":""},
		{"lv_name":"mirror","vg_name":"data","lv_size":"50","lv_attr":"rwi-a-r---","data_percent":"","metadata_percent":"","lv_health_status":"","sync_percent":"40.00"}]}]}`)
	if len(lv) != 3 || lv[0].Health != "ok" || lv[1].Health != "warning" || lv[2].Health != "rebuilding" || lv[2].Progress != 40 {
		t.Fatalf("%+v", lv)
	}
}
