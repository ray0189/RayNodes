package collect

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Collector keeps previous counter values to compute rates. Root is "/" in
// production and a fixture directory in tests.
type Collector struct {
	Root     string
	mu       sync.Mutex
	last     time.Time
	cpuPrev  map[string][]uint64
	diskPrev map[string][]uint64
	netPrev  map[string][]uint64
	sysPrev  map[string]uint64
	procPrev map[int]uint64
	oomPrev  uint64
	oomSeen  bool
	gpuAt    time.Time
	gpuCache []GPU
	ctrPrev  map[string][]uint64
	ctrInfo  map[string]ContainerInfo
	pageSize uint64
	hz       float64
	statfs   func(string) (total, used uint64, inodePct float64, err error)
}

func New(root string) *Collector {
	return &Collector{Root: root, cpuPrev: map[string][]uint64{}, diskPrev: map[string][]uint64{}, netPrev: map[string][]uint64{},
		sysPrev: map[string]uint64{}, procPrev: map[int]uint64{}, ctrPrev: map[string][]uint64{}, pageSize: uint64(os.Getpagesize()), hz: 100, statfs: realStatfs}
}

func (c *Collector) p(parts ...string) string {
	return filepath.Join(append([]string{c.Root}, parts...)...)
}

// readLimited reads at most n bytes (procfs files can be very large).
func (c *Collector) read(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, 0, 4096)
	buf := make([]byte, 32<<10)
	for int64(len(b)) < n {
		k, err := f.Read(buf)
		b = append(b, buf[:k]...)
		if err != nil {
			break
		}
	}
	if int64(len(b)) > n {
		b = b[:n]
	}
	return b, nil
}

func u64(s string) uint64  { v, _ := strconv.ParseUint(s, 10, 64); return v }
func f64(s string) float64 { v, _ := strconv.ParseFloat(s, 64); return v }
func rate(cur, prev uint64, dt float64) float64 {
	if cur < prev || dt <= 0 {
		return 0 // counter reset or first sample
	}
	return float64(cur-prev) / dt
}

// Collect gathers one sample. ctx bounds slow sources (GPU tools).
func (c *Collector) Collect(ctx context.Context) Sample {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	dt := now.Sub(c.last).Seconds()
	first := c.last.IsZero()
	c.last = now
	s := Sample{TS: now}
	fail := func(name string, err error) {
		if err != nil {
			s.Errors = append(s.Errors, name)
		}
	}
	var err error
	s.CPU, s.Sys, err = c.stat(dt)
	fail("cpu", err)
	s.Mem, err = c.meminfo()
	fail("mem", err)
	s.PSI = c.psi() // absent on old kernels: not an error
	s.Mounts = c.mounts()
	s.Disks, err = c.diskstats(dt)
	fail("disk", err)
	s.Net, err = c.netdev(dt)
	fail("net", err)
	s.Sensors = c.sensors()
	s.GPUs = c.gpus(ctx, now)
	s.Top = c.topProcs(dt)
	s.Containers = c.containers(dt)
	if s.Sys != nil {
		c.extraSys(s.Sys)
	}
	if first { // rates are meaningless on the first sample
		if s.CPU != nil {
			*s.CPU = CPU{}
		}
	}
	return s
}

// ---- /proc/stat

func (c *Collector) stat(dt float64) (*CPU, *System, error) {
	b, err := c.read(c.p("proc/stat"), 1<<20)
	if err != nil {
		return nil, nil, err
	}
	cpu := &CPU{}
	sys := &System{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		switch {
		case strings.HasPrefix(f[0], "cpu") && len(f) >= 9:
			cur := make([]uint64, 8)
			for i := range cur {
				cur[i] = u64(f[i+1])
			}
			prev, ok := c.cpuPrev[f[0]]
			c.cpuPrev[f[0]] = cur
			if !ok {
				if f[0] != "cpu" && len(cpu.Cores) < MaxCores {
					cpu.Cores = append(cpu.Cores, 0)
				}
				continue
			}
			var tot, d [8]float64
			var sum float64
			for i := range cur {
				if cur[i] >= prev[i] {
					d[i] = float64(cur[i] - prev[i])
				}
				sum += d[i]
				tot[i] = d[i]
			}
			pct := func(v float64) float64 {
				if sum == 0 {
					return 0
				}
				return v / sum * 100
			}
			busy := sum - d[3] - d[4] // minus idle and iowait
			if f[0] == "cpu" {
				cpu.Total, cpu.User, cpu.System, cpu.IOWait, cpu.Steal = pct(busy), pct(d[0]+d[1]), pct(d[2]+d[5]+d[6]), pct(d[4]), pct(d[7])
			} else if len(cpu.Cores) < MaxCores {
				cpu.Cores = append(cpu.Cores, pct(busy))
			}
		case f[0] == "ctxt":
			sys.CtxtPS = c.sysRate("ctxt", u64(f[1]), dt)
		case f[0] == "intr":
			sys.IntrPS = c.sysRate("intr", u64(f[1]), dt)
		case f[0] == "processes":
			sys.ForksPS = c.sysRate("forks", u64(f[1]), dt)
		case f[0] == "procs_running":
			sys.ProcsRunning = int(u64(f[1]))
		case f[0] == "procs_blocked":
			sys.ProcsBlocked = int(u64(f[1]))
		}
	}
	return cpu, sys, nil
}

func (c *Collector) sysRate(k string, v uint64, dt float64) float64 {
	p, ok := c.sysPrev[k]
	c.sysPrev[k] = v
	if !ok {
		return 0
	}
	return rate(v, p, dt)
}

func (c *Collector) extraSys(sys *System) {
	if b, err := c.read(c.p("proc/loadavg"), 4096); err == nil {
		if f := strings.Fields(string(b)); len(f) >= 4 {
			sys.Load1, sys.Load5, sys.Load15 = f64(f[0]), f64(f[1]), f64(f[2])
			if _, tot, ok := strings.Cut(f[3], "/"); ok {
				sys.Procs = int(u64(tot))
			}
		}
	}
	if b, err := c.read(c.p("proc/uptime"), 4096); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			sys.Uptime = uint64(f64(f[0]))
		}
	}
	if b, err := c.read(c.p("proc/sys/fs/file-nr"), 4096); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			sys.FDs = u64(f[0])
		}
	}
	if b, err := c.read(c.p("proc/vmstat"), 1<<20); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "oom_kill "); ok {
				n := u64(strings.TrimSpace(v))
				if c.oomSeen && n >= c.oomPrev {
					sys.OOMKills = n - c.oomPrev
				}
				c.oomPrev, c.oomSeen = n, true
			}
		}
	}
	for _, f := range []string{"proc/net/tcp", "proc/net/tcp6"} {
		b, err := c.read(c.p(f), 8<<20) // bounded: very busy hosts are sampled partially
		if err != nil {
			continue
		}
		for i, l := range strings.Split(string(b), "\n") {
			if i == 0 {
				continue
			}
			fs := strings.Fields(l)
			if len(fs) > 3 {
				switch fs[3] {
				case "01":
					sys.TCPEstab++
				case "06":
					sys.TCPTimeWait++
				}
			}
		}
	}
}

// ---- memory and pressure

func (c *Collector) meminfo() (*Mem, error) {
	b, err := c.read(c.p("proc/meminfo"), 64<<10)
	if err != nil {
		return nil, err
	}
	kv := map[string]uint64{}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) > 0 {
			kv[k] = u64(f[0]) * 1024
		}
	}
	m := &Mem{Total: kv["MemTotal"], Available: kv["MemAvailable"], Cached: kv["Cached"] + kv["SReclaimable"], Buffers: kv["Buffers"],
		SwapTotal: kv["SwapTotal"]}
	if kv["SwapTotal"] >= kv["SwapFree"] {
		m.SwapUsed = kv["SwapTotal"] - kv["SwapFree"]
	}
	if m.Total >= m.Available {
		m.Used = m.Total - m.Available
	}
	return m, nil
}

func (c *Collector) psi() *PSI {
	get := func(name string) (some, full float64, ok bool) {
		b, err := c.read(c.p("proc/pressure", name), 4096)
		if err != nil {
			return 0, 0, false
		}
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			v := f64(strings.TrimPrefix(f[1], "avg10="))
			if f[0] == "some" {
				some = v
			} else if f[0] == "full" {
				full = v
			}
		}
		return some, full, true
	}
	p := &PSI{}
	var ok1, ok2, ok3 bool
	p.CPUSome, _, ok1 = get("cpu")
	p.MemSome, p.MemFull, ok2 = get("memory")
	p.IOSome, p.IOFull, ok3 = get("io")
	if !ok1 && !ok2 && !ok3 {
		return nil
	}
	return p
}

// ---- filesystems

var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "vfat": true, "exfat": true,
	"f2fs": true, "ntfs": true, "ntfs3": true, "nfs": true, "nfs4": true, "cifs": true, "fuseblk": true, "bcachefs": true}

func realStatfs(p string) (uint64, uint64, float64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return 0, 0, 0, err
	}
	bs := uint64(st.Bsize)
	total, free := st.Blocks*bs, st.Bavail*bs
	used := uint64(0)
	if st.Blocks >= st.Bfree {
		used = (st.Blocks - st.Bfree) * bs
	}
	_ = free
	ip := 0.0
	if st.Files > 0 {
		ip = float64(st.Files-st.Ffree) / float64(st.Files) * 100
	}
	return total, used, ip, nil
}

func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

func (c *Collector) mounts() []Mount {
	b, err := c.read(c.p("proc/self/mounts"), 1<<20)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Mount
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || !realFS[f[2]] || seen[f[0]] {
			continue
		}
		mp := unescapeMount(f[1])
		if strings.HasPrefix(mp, "/var/lib/docker/") || strings.HasPrefix(mp, "/snap/") || strings.HasPrefix(mp, "/run/") {
			continue
		}
		seen[f[0]] = true
		tot, used, ip, err := c.statfs(filepath.Join(c.Root, mp))
		if err != nil || tot == 0 {
			continue
		}
		out = append(out, Mount{Path: mp, FS: f[2], Total: tot, Used: used, Inode: ip})
		if len(out) >= MaxMounts {
			break
		}
	}
	return out
}

// ---- block devices

var wholeDiskRE = regexp.MustCompile(`^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+|md\d+|dm-\d+)$`)

func (c *Collector) diskstats(dt float64) ([]DiskIO, error) {
	b, err := c.read(c.p("proc/diskstats"), 1<<20)
	if err != nil {
		return nil, err
	}
	var out []DiskIO
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 14 || !wholeDiskRE.MatchString(f[2]) {
			continue
		}
		name := f[2]
		cur := []uint64{u64(f[3]), u64(f[5]), u64(f[7]), u64(f[9]), u64(f[12])} // reads, sectors r, writes, sectors w, ms io
		prev, ok := c.diskPrev[name]
		c.diskPrev[name] = cur
		if len(out) >= MaxDisks {
			continue
		}
		d := DiskIO{Name: name}
		if ok {
			d.ReadIOPS, d.ReadBps = rate(cur[0], prev[0], dt), rate(cur[1], prev[1], dt)*512
			d.WriteIOP, d.WriteBps = rate(cur[2], prev[2], dt), rate(cur[3], prev[3], dt)*512
			d.Util = rate(cur[4], prev[4], dt) / 10 // ms per s -> %
			if d.Util > 100 {
				d.Util = 100
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// ---- network interfaces

func (c *Collector) netdev(dt float64) ([]NetIf, error) {
	b, err := c.read(c.p("proc/net/dev"), 1<<20)
	if err != nil {
		return nil, err
	}
	agg := map[string][]uint64{}
	var order []string
	for _, l := range strings.Split(string(b), "\n") {
		name, rest, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if len(f) < 16 || name == "lo" {
			continue
		}
		key := name
		if strings.HasPrefix(name, "veth") {
			key = "veth*" // container interfaces are summed (cardinality)
		}
		v := []uint64{u64(f[0]), u64(f[1]), u64(f[2]) + u64(f[10]), u64(f[3]) + u64(f[11]), u64(f[8]), u64(f[9])}
		if a, ok := agg[key]; ok {
			for i := range a {
				a[i] += v[i]
			}
		} else {
			agg[key] = v
			order = append(order, key)
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return agg[order[i]][0]+agg[order[i]][4] > agg[order[j]][0]+agg[order[j]][4] })
	var out []NetIf
	for _, k := range order {
		cur := agg[k]
		prev, ok := c.netPrev[k]
		c.netPrev[k] = cur
		if len(out) >= MaxIfaces {
			continue
		}
		n := NetIf{Name: k, Up: true}
		if k != "veth*" {
			if b, err := c.read(c.p("sys/class/net", k, "operstate"), 64); err == nil {
				st := strings.TrimSpace(string(b))
				n.Up = st == "up" || st == "unknown"
			}
			if b, err := c.read(c.p("sys/class/net", k, "speed"), 64); err == nil {
				if sp, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && sp > 0 {
					n.Speed = sp
				}
			}
		}
		if ok {
			n.RxBps, n.RxPps = rate(cur[0], prev[0], dt), rate(cur[1], prev[1], dt)
			n.TxBps, n.TxPps = rate(cur[4], prev[4], dt), rate(cur[5], prev[5], dt)
			n.Errs, n.Drops = rate(cur[2], prev[2], dt), rate(cur[3], prev[3], dt)
		}
		out = append(out, n)
	}
	return out, nil
}

// ---- temperatures

func (c *Collector) sensors() []Sensor {
	var out []Sensor
	hw, _ := filepath.Glob(c.p("sys/class/hwmon/hwmon*"))
	for _, h := range hw {
		chip := "hwmon"
		if b, err := c.read(filepath.Join(h, "name"), 128); err == nil {
			chip = strings.TrimSpace(string(b))
		}
		ins, _ := filepath.Glob(filepath.Join(h, "temp*_input"))
		sort.Strings(ins)
		for _, in := range ins {
			b, err := c.read(in, 64)
			if err != nil {
				continue
			}
			v := f64(strings.TrimSpace(string(b))) / 1000
			if v <= 0 || v > 150 {
				continue
			}
			label := strings.TrimSuffix(filepath.Base(in), "_input")
			if lb, err := c.read(strings.TrimSuffix(in, "_input")+"_label", 128); err == nil {
				label = strings.TrimSpace(string(lb))
			}
			out = append(out, Sensor{Name: chip + " " + label, C: v})
			if len(out) >= MaxSensors {
				return out
			}
		}
	}
	if len(out) == 0 {
		tz, _ := filepath.Glob(c.p("sys/class/thermal/thermal_zone*"))
		for _, z := range tz {
			b, err := c.read(filepath.Join(z, "temp"), 64)
			if err != nil {
				continue
			}
			v := f64(strings.TrimSpace(string(b))) / 1000
			if v <= 0 || v > 150 {
				continue
			}
			name := filepath.Base(z)
			if t, err := c.read(filepath.Join(z, "type"), 64); err == nil {
				name = strings.TrimSpace(string(t))
			}
			out = append(out, Sensor{Name: name, C: v})
			if len(out) >= MaxSensors {
				break
			}
		}
	}
	return out
}

// ---- GPUs (NVIDIA via nvidia-smi at most every 10 s; AMD via sysfs)

var nvidiaSMI = "nvidia-smi"

func (c *Collector) gpus(ctx context.Context, now time.Time) []GPU {
	if now.Sub(c.gpuAt) < 10*time.Second && c.gpuAt.After(time.Time{}) {
		return c.gpuCache
	}
	c.gpuAt = now
	var out []GPU
	if path, err := exec.LookPath(nvidiaSMI); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		b, err := exec.CommandContext(cctx, path, "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw", "--format=csv,noheader,nounits").Output()
		cancel()
		if err == nil {
			for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				f := strings.Split(l, ",")
				if len(f) < 6 || len(out) >= MaxGPUs {
					continue
				}
				for i := range f {
					f[i] = strings.TrimSpace(f[i])
				}
				g := GPU{Name: f[0], Util: f64(f[1]), MemUsed: u64(f[2]) << 20, MemTot: u64(f[3]) << 20}
				if t, err := strconv.ParseFloat(f[4], 64); err == nil {
					g.TempC = &t
				}
				if p, err := strconv.ParseFloat(f[5], 64); err == nil {
					g.PowerW = &p
				}
				out = append(out, g)
			}
		}
	}
	cards, _ := filepath.Glob(c.p("sys/class/drm/card[0-9]*/device/gpu_busy_percent"))
	for _, busy := range cards {
		if len(out) >= MaxGPUs {
			break
		}
		dev := filepath.Dir(busy)
		b, err := c.read(busy, 64)
		if err != nil {
			continue
		}
		g := GPU{Name: filepath.Base(filepath.Dir(dev)), Util: f64(strings.TrimSpace(string(b)))}
		if v, err := c.read(filepath.Join(dev, "mem_info_vram_used"), 64); err == nil {
			g.MemUsed = u64(strings.TrimSpace(string(v)))
		}
		if v, err := c.read(filepath.Join(dev, "mem_info_vram_total"), 64); err == nil {
			g.MemTot = u64(strings.TrimSpace(string(v)))
		}
		out = append(out, g)
	}
	c.gpuCache = out
	return out
}

// ---- top processes by CPU (bounded scan)

func (c *Collector) topProcs(dt float64) []Proc {
	ents, err := os.ReadDir(c.p("proc"))
	if err != nil {
		return nil
	}
	cur := map[int]uint64{}
	var ps []Proc
	for i, e := range ents {
		if i > 20000 {
			break
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := c.read(c.p("proc", e.Name(), "stat"), 4096)
		if err != nil {
			continue
		}
		s := string(b)
		lp, rp := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if lp < 0 || rp < lp {
			continue
		}
		f := strings.Fields(s[rp+1:])
		if len(f) < 22 {
			continue
		}
		ticks := u64(f[11]) + u64(f[12])
		cur[pid] = ticks
		p := Proc{PID: pid, Name: s[lp+1 : rp], RSS: u64(f[21]) * c.pageSize}
		if prev, ok := c.procPrev[pid]; ok && dt > 0 {
			p.CPU = rate(ticks, prev, dt) / c.hz * 100
		}
		ps = append(ps, p)
	}
	c.procPrev = cur
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].CPU != ps[j].CPU {
			return ps[i].CPU > ps[j].CPU
		}
		return ps[i].RSS > ps[j].RSS
	})
	if len(ps) > MaxTopProc {
		ps = ps[:MaxTopProc]
	}
	return ps
}
