// Package ops executes node operations. In production it runs inside
// raynodes-helper (root, local unix socket only); the network-facing agent is
// unprivileged and merely relays requests after checking node policy. The
// helper re-checks the same root-owned policy, so a compromised agent process
// cannot exceed it.
package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

// Policy is node-side configuration the controller cannot change.
type Policy struct {
	AllowTerminal bool     `json:"allow_terminal"`
	AllowDocker   bool     `json:"allow_docker"`
	AllowFiles    bool     `json:"allow_files"`
	AllowPackages bool     `json:"allow_packages"`
	AllowNetwork  bool     `json:"allow_network"`
	AllowAdmin    bool     `json:"allow_admin"`
	TerminalUser  string   `json:"terminal_user,omitempty"`
	FileRoots     []string `json:"file_roots,omitempty"`
	NetworkAllow  []string `json:"network_allow,omitempty"`
	DockerSocket  string   `json:"docker_socket,omitempty"`
	// CollectLogs streams journal entries at or above LogMinPriority to the
	// controller. Off unless set on the node.
	CollectLogs    bool `json:"collect_logs,omitempty"`
	LogMinPriority *int `json:"log_min_priority,omitempty"` // 0 emerg … 7 debug; default 4 (warning)
	// ProbeAllow lists CIDRs/IPs this node may run synthetic checks against.
	// Empty disables probing from this node.
	ProbeAllow []string `json:"probe_allow,omitempty"`
	// FIMPaths adds absolute paths or globs to the files whose digests are
	// watched for changes (the defaults always apply).
	FIMPaths []string `json:"fim_paths,omitempty"`
	// AllowBackup lets the controller run restic backups of this node (as
	// root, read-only). RestoreRoots lists the only directories restores may
	// write into; empty disables restores.
	AllowBackup  bool     `json:"allow_backup,omitempty"`
	RestoreRoots []string `json:"restore_roots,omitempty"`
	// AllowAntivirus lets the controller run ClamAV scans (as root,
	// read-only) and quarantine files ClamAV detects.
	AllowAntivirus bool `json:"allow_antivirus,omitempty"`
}

func (p Policy) Allows(cap string) bool {
	switch cap {
	case protocol.CapMonitor:
		return true
	case protocol.CapTerminal:
		return p.AllowTerminal
	case protocol.CapDocker:
		return p.AllowDocker
	case protocol.CapFiles:
		return p.AllowFiles && len(p.FileRoots) > 0
	case protocol.CapPackages:
		return p.AllowPackages
	case protocol.CapNetwork:
		return p.AllowNetwork
	case protocol.CapAdmin:
		return p.AllowAdmin
	case protocol.CapLogs:
		return p.CollectLogs
	case protocol.CapProbe:
		return len(p.ProbeAllow) > 0
	case protocol.CapBackup:
		return p.AllowBackup
	case protocol.CapAntivirus:
		return p.AllowAntivirus
	}
	return false
}

func (p Policy) Caps() []string {
	var out []string
	for _, c := range protocol.AllCaps {
		if p.Allows(c) {
			out = append(out, c)
		}
	}
	return out
}

type rpcFn func(ctx context.Context, e *Executor, args json.RawMessage) (any, error)

// streamFn validates args and returns a runner that takes over the conn
// after the OK response has been sent.
type streamFn func(ctx context.Context, e *Executor, args json.RawMessage) (result any, run func(net.Conn) error, err error)

var rpcs = map[string]rpcFn{}
var streams = map[string]streamFn{}

type Executor struct {
	Policy Policy
	Log    *slog.Logger
	// Privileged is true inside raynodes-helper (running as root).
	Privileged bool
	// ReleaseRepo/ReleasePubKey enable signed self-update (helper only).
	ReleaseRepo   string
	ReleasePubKey string
}

func (e *Executor) log() *slog.Logger {
	if e.Log == nil {
		return slog.Default()
	}
	return e.Log
}

// Serve reads one request from conn and executes it.
func (e *Executor) Serve(conn net.Conn) {
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var req protocol.OpRequest
	if err := frame.ReadJSON(conn, &req, protocol.MaxControlFrame); err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})
	e.ServeRequest(conn, req)
}

func respond(conn net.Conn, res any, err error) error {
	r := protocol.OpResponse{OK: err == nil}
	if err != nil {
		r.Error = err.Error()
	} else if res != nil {
		b, merr := json.Marshal(res)
		if merr != nil {
			r = protocol.OpResponse{Error: "encode result"}
		}
		r.Result = b
	}
	return frame.WriteJSON(conn, r)
}

// ErrPolicy is returned when node policy forbids an operation.
var ErrPolicy = errors.New("operation disabled by node policy")

// Check validates an op against the table and node policy.
func (e *Executor) Check(op string) (protocol.OpSpec, error) {
	spec, ok := protocol.Ops[op]
	if !ok {
		return spec, fmt.Errorf("unknown operation %q", op)
	}
	if !e.Policy.Allows(spec.Cap) {
		return spec, ErrPolicy
	}
	return spec, nil
}

func (e *Executor) ServeRequest(conn net.Conn, req protocol.OpRequest) {
	defer conn.Close()
	spec, err := e.Check(req.Op)
	if err != nil {
		respond(conn, nil, err)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	if spec.Stream {
		fn, ok := streams[req.Op]
		if !ok {
			respond(conn, nil, errors.New("operation not available on this node"))
			return
		}
		res, run, err := fn(ctx, e, req.Args)
		if err != nil {
			respond(conn, nil, err)
			return
		}
		if respond(conn, res, nil) != nil {
			return
		}
		err = run(conn)
		e.log().Info("op", "op", req.Op, "actor", req.Actor, "ok", err == nil, "ms", time.Since(start).Milliseconds())
		return
	}
	fn, ok := rpcs[req.Op]
	if !ok {
		respond(conn, nil, errors.New("operation not available on this node"))
		return
	}
	rctx, rcancel := context.WithTimeout(ctx, 15*time.Minute)
	defer rcancel()
	res, err := fn(rctx, e, req.Args)
	e.log().Info("op", "op", req.Op, "actor", req.Actor, "ok", err == nil, "ms", time.Since(start).Milliseconds())
	respond(conn, res, err)
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

// TargetAllowed reports whether host:port is permitted by allow. Entries are
// exact "host:port" or "host:*" (any port on that exact host). Hostnames are
// compared literally; nothing is resolved or pattern-matched beyond that.
func TargetAllowed(allow []string, target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		return false
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return false
	}
	for _, a := range allow {
		ah, ap, err := net.SplitHostPort(a)
		if err != nil {
			continue
		}
		if ah == host && (ap == port || ap == "*") {
			return true
		}
	}
	return false
}
