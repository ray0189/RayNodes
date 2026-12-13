package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainersFromCgroups(t *testing.T) {
	root := t.TempDir()
	id := strings.Repeat("c0", 32)
	d := filepath.Join(root, "sys/fs/cgroup/system.slice/docker-"+id+".scope")
	os.MkdirAll(d, 0o755)
	os.MkdirAll(filepath.Join(root, "sys/fs/cgroup/system.slice/ssh.service"), 0o755) // not a container
	w := func(f, s string) { os.WriteFile(filepath.Join(d, f), []byte(s), 0o644) }
	w("cpu.stat", "usage_usec 1000000\nnr_throttled 0\nthrottled_usec 0\n")
	w("io.stat", "8:0 rbytes=1000 wbytes=2000 rios=1 wios=1\n")
	w("memory.current", "209715200\n")
	w("memory.stat", "inactive_file 10485760\n")
	w("memory.max", "max\n")
	w("pids.current", "12\n")
	w("memory.events", "low 0\nhigh 0\nmax 0\noom 1\noom_kill 1\n")
	c := New(root)
	c.SetContainerInfo(map[string]ContainerInfo{id: {Name: "web", Restarts: 3, Health: "healthy"}})
	if cs := c.containers(0); len(cs) != 1 || cs[0].CPU != 0 {
		t.Fatalf("first sample: %+v", cs)
	}
	w("cpu.stat", "usage_usec 3000000\nnr_throttled 5\nthrottled_usec 500000\n")
	w("io.stat", "8:0 rbytes=3000 wbytes=2000\n8:16 rbytes=1000 wbytes=0\n")
	cs := c.containers(2)
	if len(cs) != 1 {
		t.Fatal(cs)
	}
	g := cs[0]
	if g.ID != id[:12] || g.Name != "web" || g.Restarts == nil || *g.Restarts != 3 || g.Health != "healthy" {
		t.Fatalf("meta: %+v", g)
	}
	if g.CPU != 100 || g.ThrottledPct != 25 || g.ReadBps != 1500 || g.WriteBps != 0 {
		t.Fatalf("rates: %+v", g)
	}
	if g.Mem != 200<<20-10<<20 || g.MemLimit != 0 || g.Pids != 12 || g.OOMKills != 1 {
		t.Fatalf("mem: %+v", g)
	}
	// Counter reset (container restarted) gives zero, not a spike.
	w("cpu.stat", "usage_usec 10\nthrottled_usec 0\n")
	if cs := c.containers(2); cs[0].CPU != 0 {
		t.Fatalf("reset: %+v", cs[0])
	}
}
