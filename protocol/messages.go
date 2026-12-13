// Package protocol defines RayNodes wire messages.
package protocol

import (
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	EnrolPath       = "/agent/v1/enroll"
	ConnectPath     = "/agent/v1/connect"
	EnrolSigContext = "raynodes-enrol-v1"
	EnrolExporter   = "EXPORTER-raynodes-enrol-v1"
	MaxControlFrame = 64 << 10
	StreamHello     = "hello"
	StreamMetrics   = "metrics"
	// StreamMetrics2 carries acknowledged batches of detailed samples
	// (agent -> controller) and control messages (controller -> agent).
	StreamMetrics2  = "metrics2"
	MaxMetricsFrame = 1 << 20
	MaxBatchSamples = 120
	StreamRenew     = "renew"
)

// EnrolRequest proves possession of the node key by signing the TLS exporter
// of the current inner TLS session, binding the proof to this session only.
type EnrolRequest struct {
	Hostname     string `json:"hostname"`
	PublicKey    []byte `json:"public_key"`
	Signature    []byte `json:"signature"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
	// Token is an optional pre-authorised enrolment token (base64url, 256
	// bits). It travels only inside the pinned inner TLS session. With a
	// valid token the controller answers with an EnrolResult directly.
	Token string `json:"token,omitempty"`
}

// EnrolTokenBytes is the size of a pre-authorised enrolment token.
const EnrolTokenBytes = 32

type EnrolCode struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at"`
}

type EnrolResult struct {
	Status  string `json:"status"` // approved | denied | expired
	NodeID  string `json:"node_id,omitempty"`
	CertPEM string `json:"cert_pem,omitempty"`
}

// EnrolSignedMessage is the byte string signed during enrolment.
func EnrolSignedMessage(exporter []byte, hostname string, pub []byte) []byte {
	h := sha256.Sum256([]byte(hostname))
	m := append([]byte(EnrolSigContext), 0)
	m = append(m, exporter...)
	m = append(m, h[:]...)
	return append(m, pub...)
}

type StreamHeader struct {
	Type string `json:"type"`
}

type Hello struct {
	AgentVersion string   `json:"agent_version"`
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Platform     string   `json:"platform"`
	Kernel       string   `json:"kernel"`
	Arch         string   `json:"arch"`
	Capabilities []string `json:"capabilities"`
}

type Metrics struct {
	TS         time.Time `json:"ts"`
	CPUPercent float64   `json:"cpu"`
	MemUsed    uint64    `json:"mem_used"`
	MemTotal   uint64    `json:"mem_total"`
	SwapUsed   uint64    `json:"swap_used"`
	SwapTotal  uint64    `json:"swap_total"`
	DiskUsed   uint64    `json:"disk_used"`
	DiskTotal  uint64    `json:"disk_total"`
	NetRx      uint64    `json:"net_rx"`
	NetTx      uint64    `json:"net_tx"`
	Load1      float64   `json:"load1"`
	Uptime     uint64    `json:"uptime"`
	MaxTempC   *float64  `json:"max_temp_c,omitempty"`
}

type RenewResponse struct {
	CertPEM string `json:"cert_pem,omitempty"`
	Error   string `json:"error,omitempty"`
}

type StreamError struct {
	Error string `json:"error"`
}

// YamuxConfig: heartbeats, write timeouts and per-stream flow-control windows
// (backpressure) for the multiplexed session.
func YamuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.EnableKeepAlive = true
	c.KeepAliveInterval = 20 * time.Second
	c.ConnectionWriteTimeout = 15 * time.Second
	c.MaxStreamWindowSize = 256 << 10
	c.AcceptBacklog = 64
	c.LogOutput = nil
	c.Logger = nopLogger{}
	return c
}

type nopLogger struct{}

func (nopLogger) Print(...any)          {}
func (nopLogger) Printf(string, ...any) {}
func (nopLogger) Println(...any)        {}

// MetricsBatch is sent by the agent. Samples are collect.Sample JSON objects.
// AgentNow is the agent clock at send time, used only to correct skew.
type MetricsBatch struct {
	Seq      uint64            `json:"seq"` // sequence number of the last sample in the batch
	FirstSeq uint64            `json:"first_seq"`
	AgentNow time.Time         `json:"agent_now"`
	Interval int               `json:"interval"` // normal sampling interval, seconds
	Samples  []json.RawMessage `json:"samples"`
}

// MetricsCtl is sent by the controller: acknowledgement and live mode.
type MetricsCtl struct {
	Ack     uint64 `json:"ack,omitempty"`
	LiveFor int    `json:"live_for,omitempty"` // seconds of 1 s sampling requested (<=120)
}

// Continuous log collection (agent -> controller), acknowledged per batch.
const (
	StreamLogs  = "logs"
	MaxLogBatch = 500
	MaxLogLine  = 2048
	MaxLogFrame = 1 << 20
)

type LogLine struct {
	TS       time.Time `json:"ts"`
	Priority int       `json:"p"`
	Unit     string    `json:"u,omitempty"`
	Ident    string    `json:"i,omitempty"`
	Msg      string    `json:"m"`
}

type LogBatch struct {
	Seq      uint64    `json:"seq"`
	AgentNow time.Time `json:"now"`
	Lines    []LogLine `json:"lines"`
	Dropped  int       `json:"dropped,omitempty"` // lines skipped by the agent's rate limit
}

type LogAck struct {
	Ack uint64 `json:"ack"`
}
