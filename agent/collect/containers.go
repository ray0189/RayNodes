package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Container is one Docker (or Podman) container's resource use, read from
// cgroup v2 files. No Docker socket access is needed for these numbers;
// names, restart counts and health come from ContainerInfo, which the agent
// fetches through the privileged helper only when node policy allows Docker.
type Container struct {
	ID           string  `json:"id"` // 12-char short id
	Name         string  `json:"name,omitempty"`
	Project      string  `json:"project,omitempty"`
	State        string  `json:"state,omitempty"`
	Health       string  `json:"health,omitempty"`
	CPU          float64 `json:"cpu"`       // percent of one core
	ThrottledPct float64 `json:"throttled"` // percent of wall time throttled
	Mem          uint64  `json:"mem"`
	MemLimit     uint64  `json:"mem_limit,omitempty"` // 0 = unlimited
	ReadBps      float64 `json:"rd_bps"`
	WriteBps     float64 `json:"wr_bps"`
	Pids         uint64  `json:"pids"`
	OOMKills     uint64  `json:"oom_kills"`               // cumulative since the container started
	Restarts     *int    `json:"restarts,omitempty"`      // from Docker; absent when unknown
	LastExitOOM  bool    `json:"last_exit_oom,omitempty"` // Docker: the last exit was an OOM kill
}

type ContainerInfo struct {
	Name, Project, State, Health string
	Restarts                     int
	OOMKilled                    bool
}

const MaxContainers = 64

var scopeRE = regexp.MustCompile(`^(?:docker-|libpod-)?([0-9a-f]{64})(?:\.scope)?$`)

// SetContainerInfo replaces the id (64 hex) -> metadata map.
func (c *Collector) SetContainerInfo(m map[string]ContainerInfo) {
	c.mu.Lock()
	c.ctrInfo = m
	c.mu.Unlock()
}

func (c *Collector) containerDirs() map[string]string {
	out := map[string]string{}
	for _, base := range []string{"sys/fs/cgroup/system.slice", "sys/fs/cgroup/docker", "sys/fs/cgroup/machine.slice"} {
		ents, err := os.ReadDir(c.p(base))
		if err != nil {
			continue
		}
		for _, e := range ents {
			if m := scopeRE.FindStringSubmatch(e.Name()); m != nil && e.IsDir() {
				out[m[1]] = filepath.Join(c.p(base), e.Name())
			}
			if len(out) >= 512 {
				return out
			}
		}
	}
	return out
}

func (c *Collector) kv(path string) map[string]uint64 {
	b, err := c.read(path, 64<<10)
	if err != nil {
		return nil
	}
	m := map[string]uint64{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				m[f[0]] = v
			}
		}
	}
	return m
}

func (c *Collector) one(path string) (uint64, bool) {
	b, err := c.read(path, 256)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

func (c *Collector) containers(dt float64) []Container {
	dirs := c.containerDirs()
	if len(dirs) == 0 {
		c.ctrPrev = map[string][]uint64{}
		return nil
	}
	prev := c.ctrPrev
	c.ctrPrev = make(map[string][]uint64, len(dirs))
	var out []Container
	for id, d := range dirs {
		cs := c.kv(filepath.Join(d, "cpu.stat"))
		if cs == nil {
			continue
		}
		var rd, wr uint64
		if b, err := c.read(filepath.Join(d, "io.stat"), 64<<10); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				for _, f := range strings.Fields(l) {
					if v, ok := strings.CutPrefix(f, "rbytes="); ok {
						n, _ := strconv.ParseUint(v, 10, 64)
						rd += n
					} else if v, ok := strings.CutPrefix(f, "wbytes="); ok {
						n, _ := strconv.ParseUint(v, 10, 64)
						wr += n
					}
				}
			}
		}
		cur := []uint64{cs["usage_usec"], cs["throttled_usec"], rd, wr}
		c.ctrPrev[id] = cur
		ct := Container{ID: id[:12]}
		if p, ok := prev[id]; ok && dt > 0 {
			ct.CPU = rate(cur[0], p[0], dt) / 1e4 // usec/s -> percent of a core
			ct.ThrottledPct = clampPct(rate(cur[1], p[1], dt) / 1e4)
			ct.ReadBps, ct.WriteBps = rate(cur[2], p[2], dt), rate(cur[3], p[3], dt)
		}
		ct.Mem, _ = c.one(filepath.Join(d, "memory.current"))
		if ms := c.kv(filepath.Join(d, "memory.stat")); ms != nil && ms["inactive_file"] < ct.Mem {
			ct.Mem -= ms["inactive_file"] // same working-set definition as docker stats
		}
		ct.MemLimit, _ = c.one(filepath.Join(d, "memory.max")) // "max" fails to parse: unlimited
		ct.Pids, _ = c.one(filepath.Join(d, "pids.current"))
		if ev := c.kv(filepath.Join(d, "memory.events")); ev != nil {
			ct.OOMKills = ev["oom_kill"]
		}
		if inf, ok := c.ctrInfo[id]; ok {
			r := inf.Restarts
			ct.Name, ct.Project, ct.State, ct.Health, ct.Restarts, ct.LastExitOOM = inf.Name, inf.Project, inf.State, inf.Health, &r, inf.OOMKilled
		}
		out = append(out, ct)
	}
	// Keep the busiest when over the cap; ties by id for stability.
	sort.Slice(out, func(i, j int) bool {
		wi, wj := out[i].CPU+float64(out[i].Mem)/(1<<30), out[j].CPU+float64(out[j].Mem)/(1<<30)
		if wi != wj {
			return wi > wj
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > MaxContainers {
		out = out[:MaxContainers]
	}
	return out
}

func clampPct(v float64) float64 {
	if v > 100 {
		return 100
	}
	return v
}
