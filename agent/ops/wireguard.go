package ops

// wg.status: WireGuard interfaces and peers from `wg show all dump`
// (read-only). The interface line of that output contains the private
// key; it is never kept or returned, and preshared keys are reduced to
// whether one is set.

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

func init() { rpcs["wg.status"] = wgStatus }

type WGPeer struct {
	PublicKey     string   `json:"public_key"`
	PresharedKey  bool     `json:"preshared_key"`
	Endpoint      string   `json:"endpoint,omitempty"`
	AllowedIPs    []string `json:"allowed_ips"`
	LastHandshake int64    `json:"last_handshake"` // unix seconds, 0 = never
	RxBytes       int64    `json:"rx_bytes"`
	TxBytes       int64    `json:"tx_bytes"`
	Keepalive     int      `json:"keepalive"`
}

type WGInterface struct {
	Name       string   `json:"name"`
	PublicKey  string   `json:"public_key"`
	ListenPort int      `json:"listen_port"`
	Peers      []WGPeer `json:"peers"`
}

var wgCmd = "wg"

func wgStatus(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if _, err := exec.LookPath(wgCmd); err != nil {
		return map[string]any{"installed": false, "interfaces": []WGInterface{}}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, wgCmd, "show", "all", "dump")
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("wg show failed (needs root or CAP_NET_ADMIN)")
	}
	ifs := parseWGDump(string(out))
	return map[string]any{"installed": true, "interfaces": ifs}, nil
}

// parseWGDump parses `wg show all dump`. Interface lines have 5 fields
// (iface, private-key, public-key, port, fwmark); peer lines have 9.
func parseWGDump(s string) []WGInterface {
	var out []WGInterface
	idx := map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		switch len(f) {
		case 5:
			port, _ := strconv.Atoi(f[3])
			idx[f[0]] = len(out)
			out = append(out, WGInterface{Name: f[0], PublicKey: f[2], ListenPort: port, Peers: []WGPeer{}}) // f[1] (private key) dropped
		case 9:
			i, ok := idx[f[0]]
			if !ok {
				continue
			}
			p := WGPeer{PublicKey: f[1], PresharedKey: f[2] != "(none)" && f[2] != ""}
			if f[3] != "(none)" {
				p.Endpoint = f[3]
			}
			if f[4] != "(none)" && f[4] != "" {
				p.AllowedIPs = strings.Split(f[4], ",")
			}
			p.LastHandshake, _ = strconv.ParseInt(f[5], 10, 64)
			p.RxBytes, _ = strconv.ParseInt(f[6], 10, 64)
			p.TxBytes, _ = strconv.ParseInt(f[7], 10, 64)
			p.Keepalive, _ = strconv.Atoi(f[8])
			out[i].Peers = append(out[i].Peers, p)
		}
	}
	return out
}
