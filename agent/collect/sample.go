// Package collect gathers detailed host metrics from /proc and /sys with
// strict cardinality limits. Every collector is independent: one failing or
// missing source leaves its fields empty and never blocks the others.
package collect

import "time"

const (
	MaxCores   = 128
	MaxMounts  = 16
	MaxDisks   = 16
	MaxIfaces  = 16
	MaxSensors = 32
	MaxGPUs    = 8
	MaxTopProc = 5
)

type CPU struct {
	Total  float64   `json:"total"`
	User   float64   `json:"user"`
	System float64   `json:"system"`
	IOWait float64   `json:"iowait"`
	Steal  float64   `json:"steal"`
	Cores  []float64 `json:"cores,omitempty"`
}

type Mem struct {
	Total     uint64 `json:"total"`
	Used      uint64 `json:"used"`
	Available uint64 `json:"available"`
	Cached    uint64 `json:"cached"`
	Buffers   uint64 `json:"buffers"`
	SwapTotal uint64 `json:"swap_total"`
	SwapUsed  uint64 `json:"swap_used"`
}

// Pressure stall information (avg10, percent of time stalled).
type PSI struct {
	CPUSome float64 `json:"cpu_some"`
	MemSome float64 `json:"mem_some"`
	MemFull float64 `json:"mem_full"`
	IOSome  float64 `json:"io_some"`
	IOFull  float64 `json:"io_full"`
}

type Mount struct {
	Path  string  `json:"path"`
	FS    string  `json:"fs"`
	Total uint64  `json:"total"`
	Used  uint64  `json:"used"`
	Inode float64 `json:"inode_pct"`
}

type DiskIO struct {
	Name     string  `json:"name"`
	ReadBps  float64 `json:"read_bps"`
	WriteBps float64 `json:"write_bps"`
	ReadIOPS float64 `json:"read_iops"`
	WriteIOP float64 `json:"write_iops"`
	Util     float64 `json:"util"` // % of time busy
}

type NetIf struct {
	Name  string  `json:"name"`
	RxBps float64 `json:"rx_bps"`
	TxBps float64 `json:"tx_bps"`
	RxPps float64 `json:"rx_pps"`
	TxPps float64 `json:"tx_pps"`
	Errs  float64 `json:"errs_ps"`
	Drops float64 `json:"drops_ps"`
	Up    bool    `json:"up"`
	Speed int     `json:"speed_mbps,omitempty"`
}

type Sensor struct {
	Name string  `json:"name"`
	C    float64 `json:"c"`
}

type GPU struct {
	Name    string   `json:"name"`
	Util    float64  `json:"util"`
	MemUsed uint64   `json:"mem_used,omitempty"`
	MemTot  uint64   `json:"mem_total,omitempty"`
	TempC   *float64 `json:"temp_c,omitempty"`
	PowerW  *float64 `json:"power_w,omitempty"`
}

type Proc struct {
	PID  int     `json:"pid"`
	Name string  `json:"name"`
	CPU  float64 `json:"cpu"`
	RSS  uint64  `json:"rss"`
}

type System struct {
	Load1        float64 `json:"load1"`
	Load5        float64 `json:"load5"`
	Load15       float64 `json:"load15"`
	Procs        int     `json:"procs"`
	ProcsRunning int     `json:"procs_running"`
	ProcsBlocked int     `json:"procs_blocked"`
	CtxtPS       float64 `json:"ctxt_ps"`
	IntrPS       float64 `json:"intr_ps"`
	ForksPS      float64 `json:"forks_ps"`
	FDs          uint64  `json:"fds"`
	TCPEstab     int     `json:"tcp_estab"`
	TCPTimeWait  int     `json:"tcp_timewait"`
	OOMKills     uint64  `json:"oom_kills"` // new since previous sample
	Uptime       uint64  `json:"uptime"`
}

// Sample is one full observation. Pointers/slices are nil when unavailable.
type Sample struct {
	TS         time.Time   `json:"ts"`
	CPU        *CPU        `json:"cpu,omitempty"`
	Mem        *Mem        `json:"mem,omitempty"`
	PSI        *PSI        `json:"psi,omitempty"`
	Mounts     []Mount     `json:"mounts,omitempty"`
	Disks      []DiskIO    `json:"disks,omitempty"`
	Net        []NetIf     `json:"net,omitempty"`
	Sensors    []Sensor    `json:"sensors,omitempty"`
	GPUs       []GPU       `json:"gpus,omitempty"`
	Top        []Proc      `json:"top,omitempty"`
	Sys        *System     `json:"sys,omitempty"`
	Containers []Container `json:"containers,omitempty"`
	// Errors names collectors that failed this round (no details: no paths).
	Errors []string `json:"errors,omitempty"`
}
