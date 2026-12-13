package collect

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, root, rel, content string) {
	p := filepath.Join(root, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T, root string, step int) {
	// step 0 then step 1 one "second" later with known deltas
	k := uint64(step)
	_ = k
	stat := map[int]string{
		0: "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0 0 0\ncpu1 50 0 50 350 50 0 0 0 0 0\nintr 1000 1 2\nctxt 5000\nprocesses 300\nprocs_running 2\nprocs_blocked 1\n",
		1: "cpu  150 0 150 750 150 0 0 0 0 0\ncpu0 100 0 100 350 50 0 0 0 0 0\ncpu1 50 0 50 400 100 0 0 0 0 0\nintr 1500 1 2\nctxt 7000\nprocesses 310\nprocs_running 3\nprocs_blocked 0\n",
	}[step]
	write(t, root, "proc/stat", stat)
	write(t, root, "proc/meminfo", "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 600 kB\nBuffers: 10 kB\nCached: 200 kB\nSReclaimable: 50 kB\nSwapTotal: 500 kB\nSwapFree: 400 kB\n")
	write(t, root, "proc/pressure/cpu", "some avg10=1.50 avg60=1.00 avg300=0.50 total=1\n")
	write(t, root, "proc/pressure/memory", "some avg10=2.00 avg60=0 avg300=0 total=1\nfull avg10=0.25 avg60=0 avg300=0 total=1\n")
	write(t, root, "proc/pressure/io", "some avg10=3.00 avg60=0 avg300=0 total=1\nfull avg10=1.00 avg60=0 avg300=0 total=1\n")
	disk := map[int]string{
		0: "   8       0 sda 100 0 1000 0 50 0 2000 0 0 100 0\n   8       1 sda1 100 0 1000 0 50 0 2000 0 0 100 0\n   7       0 loop0 1 0 1 0 0 0 0 0 0 0 0\n 259 0 nvme0n1 10 0 10 0 10 0 10 0 0 0 0\n",
		1: "   8       0 sda 200 0 3000 0 150 0 6000 0 0 600 0\n   8       1 sda1 200 0 3000 0 150 0 6000 0 0 600 0\n   7       0 loop0 1 0 1 0 0 0 0 0 0 0 0\n 259 0 nvme0n1 10 0 10 0 10 0 10 0 0 0 0\n",
	}[step]
	write(t, root, "proc/diskstats", disk)
	net := map[int]string{
		0: "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 999 9 0 0 0 0 0 0 999 9 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\nveth1: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\nveth2: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n",
		1: "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 999 9 0 0 0 0 0 0 999 9 0 0 0 0 0 0\n  eth0: 5000 50 1 2 0 0 0 0 4000 40 0 0 0 0 0 0\nveth1: 300 3 0 0 0 0 0 0 100 1 0 0 0 0 0 0\nveth2: 300 3 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n",
	}[step]
	write(t, root, "proc/net/dev", net)
	write(t, root, "sys/class/net/eth0/operstate", "up\n")
	write(t, root, "sys/class/net/eth0/speed", "1000\n")
	write(t, root, "sys/class/hwmon/hwmon0/name", "coretemp\n")
	write(t, root, "sys/class/hwmon/hwmon0/temp1_input", "45000\n")
	write(t, root, "sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n")
	write(t, root, "sys/class/hwmon/hwmon0/temp2_input", "200000\n") // bogus, filtered
	write(t, root, "proc/loadavg", "0.50 0.40 0.30 2/345 999\n")
	write(t, root, "proc/uptime", "12345.67 100.0\n")
	write(t, root, "proc/sys/fs/file-nr", "1500 0 100000\n")
	write(t, root, "proc/vmstat", map[int]string{0: "nr_free 1\noom_kill 0\n", 1: "nr_free 1\noom_kill 2\n"}[step])
	write(t, root, "proc/net/tcp", "  sl local rem st\n 0: a b 01 x\n 1: a b 06 x\n 2: a b 01 x\n")
	write(t, root, "proc/self/mounts", "/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\noverlay /var/lib/docker/overlay2/x/merged overlay rw 0 0\n/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n")
	write(t, root, "sys/class/drm/card0/device/gpu_busy_percent", "37\n")
	write(t, root, "sys/class/drm/card0/device/mem_info_vram_used", "1048576\n")
	write(t, root, "proc/4242/stat", map[int]string{0: "4242 (my (weird) proc) S 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 1 1000 25 0", 1: "4242 (my (weird) proc) S 1 1 1 0 -1 0 0 0 0 0 150 100 0 0 20 0 1 0 1 1000 25 0"}[step])
}

func near(a, b float64) bool { return math.Abs(a-b) <= 0.01+math.Abs(b)*0.001 }

func TestCollectorParsesFixtures(t *testing.T) {
	root := t.TempDir()
	fixture(t, root, 0)
	nvidiaSMI = "definitely-not-installed"
	c := New(root)
	c.statfs = func(p string) (uint64, uint64, float64, error) { return 1000, 250, 10, nil }
	c.Collect(context.Background())
	fixture(t, root, 1)
	c.last = time.Now().Add(-1 * time.Second) // exactly 1 s window
	s := c.Collect(context.Background())

	if len(s.Errors) != 0 {
		t.Fatalf("errors: %v", s.Errors)
	}
	// cpu: delta user 50 sys 50 idle 50 iowait 50 => busy 100/200 = 50%
	if !near(s.CPU.Total, 50) || !near(s.CPU.IOWait, 25) || len(s.CPU.Cores) != 2 || !near(s.CPU.Cores[0], 100) || !near(s.CPU.Cores[1], 0) {
		t.Fatalf("cpu %+v", s.CPU)
	}
	if s.Mem.Used != 400*1024 || s.Mem.SwapUsed != 100*1024 || s.Mem.Cached != 250*1024 {
		t.Fatalf("mem %+v", s.Mem)
	}
	if s.PSI == nil || s.PSI.MemFull != 0.25 || s.PSI.IOSome != 3 {
		t.Fatalf("psi %+v", s.PSI)
	}
	if len(s.Disks) != 2 || s.Disks[0].Name != "sda" || !near(s.Disks[0].ReadBps, 2000*512) || !near(s.Disks[0].Util, 50) || !near(s.Disks[0].WriteIOP, 100) {
		t.Fatalf("disks %+v", s.Disks)
	}
	var eth, veth *NetIf
	for i := range s.Net {
		switch s.Net[i].Name {
		case "eth0":
			eth = &s.Net[i]
		case "veth*":
			veth = &s.Net[i]
		case "lo":
			t.Fatal("loopback included")
		}
	}
	if eth == nil || !near(eth.RxBps, 4000) || !near(eth.Drops, 2) || eth.Speed != 1000 || veth == nil || !near(veth.RxBps, 400) {
		t.Fatalf("net %+v", s.Net)
	}
	if len(s.Sensors) != 1 || s.Sensors[0].Name != "coretemp Package id 0" || s.Sensors[0].C != 45 {
		t.Fatalf("sensors %+v", s.Sensors)
	}
	if len(s.GPUs) != 1 || s.GPUs[0].Util != 37 {
		t.Fatalf("gpu %+v", s.GPUs)
	}
	if !near(s.Sys.CtxtPS, 2000) || !near(s.Sys.ForksPS, 10) || s.Sys.Procs != 345 || s.Sys.FDs != 1500 || s.Sys.TCPEstab != 2 || s.Sys.TCPTimeWait != 1 || s.Sys.OOMKills != 2 || s.Sys.Load5 != 0.4 {
		t.Fatalf("sys %+v", s.Sys)
	}
	if len(s.Mounts) != 2 || s.Mounts[1].Path != "/mnt/my disk" {
		t.Fatalf("mounts %+v", s.Mounts)
	}
	if len(s.Top) == 0 || s.Top[0].Name != "my (weird) proc" || !near(s.Top[0].CPU, 100) {
		t.Fatalf("top %+v", s.Top)
	}
}

func TestCounterResetGivesZeroNotSpike(t *testing.T) {
	if rate(5, 10, 1) != 0 {
		t.Fatal("negative delta must be 0")
	}
}

func TestMissingSourcesDoNotPanic(t *testing.T) {
	c := New(t.TempDir())
	s := c.Collect(context.Background())
	if s.CPU != nil || len(s.Errors) == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestRealHostSmoke(t *testing.T) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("not Linux")
	}
	c := New("/")
	c.Collect(context.Background())
	time.Sleep(200 * time.Millisecond)
	s := c.Collect(context.Background())
	if s.CPU == nil || s.Mem == nil || s.Mem.Total == 0 {
		t.Fatalf("%+v", s)
	}
}
