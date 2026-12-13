package agentcore

import (
	"runtime"
	"time"

	"github.com/raynodes/raynodes/protocol"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/sensors"
)

type collector struct{}

func newCollector() *collector {
	_, _ = cpu.Percent(0, false) // prime the delta
	return &collector{}
}

// collect reads real system metrics; fields that cannot be read stay zero.
func (*collector) collect() protocol.Metrics {
	m := protocol.Metrics{TS: time.Now()}
	if p, err := cpu.Percent(0, false); err == nil && len(p) > 0 {
		m.CPUPercent = p[0]
	}
	if v, err := mem.VirtualMemory(); err == nil {
		m.MemUsed, m.MemTotal = v.Used, v.Total
	}
	if s, err := mem.SwapMemory(); err == nil {
		m.SwapUsed, m.SwapTotal = s.Used, s.Total
	}
	if d, err := disk.Usage("/"); err == nil {
		m.DiskUsed, m.DiskTotal = d.Used, d.Total
	}
	if n, err := gnet.IOCounters(false); err == nil && len(n) > 0 {
		m.NetRx, m.NetTx = n[0].BytesRecv, n[0].BytesSent
	}
	if l, err := load.Avg(); err == nil {
		m.Load1 = l.Load1
	}
	if u, err := host.Uptime(); err == nil {
		m.Uptime = u
	}
	if runtime.GOOS == "linux" {
		if ts, err := sensors.SensorsTemperatures(); err == nil {
			var max float64
			for _, t := range ts {
				if t.Temperature > max && t.Temperature < 150 {
					max = t.Temperature
				}
			}
			if max > 0 {
				m.MaxTempC = &max
			}
		}
	}
	return m
}

func hostInfo() protocol.Hello {
	h := protocol.Hello{Arch: runtime.GOARCH, OS: runtime.GOOS}
	if i, err := host.Info(); err == nil {
		h.Hostname, h.Platform, h.Kernel = i.Hostname, i.Platform+" "+i.PlatformVersion, i.KernelVersion
	}
	return h
}
