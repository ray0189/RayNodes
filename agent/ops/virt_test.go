package ops

import (
	"context"
	"os"
	"os/exec"
	"testing"
)

func TestParseDomstats(t *testing.T) {
	v := parseDomstats("Domain: 'web'\n  state.state=1\n  state.reason=1\n  cpu.time=5000\n  balloon.current=1048576\n  balloon.maximum=2097152\n  vcpu.current=2\n  net.count=1\n  block.count=2\n  block.0.allocation=100\n  block.1.allocation=50\n\nDomain: 'old'\n  state.state=5\n")
	if len(v) != 2 || v[0].Name != "web" || v[0].State != "running" || v[0].VCPUs != 2 || v[0].MemoryKiB != 1048576 || v[0].DiskBytes != 150 || v[0].Disks != 2 || v[1].State != "shut off" {
		t.Fatalf("%+v", v)
	}
}

// libvirt's built-in test driver (real virsh, mock hypervisor; opt-in).
func TestVMListLibvirtTestDriver(t *testing.T) {
	if os.Getenv("RAYNODES_LIVE_VIRSH") != "1" {
		t.Skip("set RAYNODES_LIVE_VIRSH=1 where virsh is installed")
	}
	if _, err := exec.LookPath("virsh"); err != nil {
		t.Skip("no virsh")
	}
	LibvirtURI = "test:///default"
	defer func() { LibvirtURI = "qemu:///system" }()
	r, err := vmList(context.Background(), &Executor{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	vms := r.(map[string]any)["vms"].([]VM)
	t.Logf("%+v", vms)
	if len(vms) != 1 || vms[0].Name != "test" || vms[0].State != "running" || vms[0].VCPUs < 1 || vms[0].MemoryKiB == 0 {
		t.Fatalf("%+v", vms)
	}
}
