package ops

// vm.list: libvirt domains on the device, read-only (`virsh -r domstats`).
// Lifecycle actions are not offered yet.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func init() { rpcs["vm.list"] = vmList }

var LibvirtURI = "qemu:///system"

type VM struct {
	Name      string `json:"name"`
	State     string `json:"state"`
	VCPUs     int    `json:"vcpus"`
	MemoryKiB int64  `json:"memory_kib"`
	MaxMemKiB int64  `json:"max_memory_kib"`
	CPUTimeNS int64  `json:"cpu_time_ns"`
	Disks     int    `json:"disks"`
	DiskBytes int64  `json:"disk_bytes"` // allocated
	NICs      int    `json:"nics"`
}

// virDomainState values.
var vmStates = []string{"no state", "running", "blocked", "paused", "shutting down", "shut off", "crashed", "suspended"}

func vmList(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if _, err := exec.LookPath("virsh"); err != nil {
		return map[string]any{"installed": false, "vms": []VM{}}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "virsh", "-r", "-c", LibvirtURI, "domstats", "--raw", "--state", "--cpu-total", "--balloon", "--vcpu", "--block", "--interface")
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, errors.New("virsh: " + clip200(strings.TrimSpace(string(ee.Stderr))))
		}
		return nil, err
	}
	vms := parseDomstats(string(out))
	if len(vms) > 500 {
		vms = vms[:500]
	}
	// Some drivers leave vCPUs and memory out of domstats: ask dominfo.
	for i := range vms {
		if vms[i].VCPUs != 0 && vms[i].MaxMemKiB != 0 {
			continue
		}
		c := exec.CommandContext(ctx, "virsh", "-r", "-c", LibvirtURI, "dominfo", "--domain", vms[i].Name)
		c.Env = baseEnv()
		if o, err := c.Output(); err == nil {
			applyDominfo(&vms[i], string(o))
		}
	}
	return map[string]any{"installed": true, "vms": vms}, nil
}

func applyDominfo(v *VM, s string) {
	for _, l := range strings.Split(s, "\n") {
		k, val, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(val), "KiB"))
		n, _ := strconv.ParseInt(val, 10, 64)
		switch strings.TrimSpace(k) {
		case "CPU(s)":
			if v.VCPUs == 0 {
				v.VCPUs = int(n)
			}
		case "Max memory":
			if v.MaxMemKiB == 0 {
				v.MaxMemKiB = n
			}
		case "Used memory":
			if v.MemoryKiB == 0 {
				v.MemoryKiB = n
			}
		}
	}
}

func parseDomstats(s string) []VM {
	vms := []VM{}
	var cur *VM
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "Domain: ") {
			vms = append(vms, VM{Name: strings.Trim(strings.TrimPrefix(l, "Domain: "), "'"), State: "unknown"})
			cur = &vms[len(vms)-1]
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || cur == nil {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch {
		case k == "state.state":
			if n >= 0 && int(n) < len(vmStates) {
				cur.State = vmStates[n]
			}
		case k == "vcpu.current":
			cur.VCPUs = int(n)
		case k == "balloon.current":
			cur.MemoryKiB = n
		case k == "balloon.maximum":
			cur.MaxMemKiB = n
		case k == "cpu.time":
			cur.CPUTimeNS = n
		case k == "block.count":
			cur.Disks = int(n)
		case k == "net.count":
			cur.NICs = int(n)
		case strings.HasPrefix(k, "block.") && strings.HasSuffix(k, ".allocation"):
			cur.DiskBytes += n
		}
	}
	return vms
}
