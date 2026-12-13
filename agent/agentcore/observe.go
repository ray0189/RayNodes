package agentcore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/raynodes/raynodes/agent/collect"
	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

// openHelper starts an operation on the privileged helper (or in-process
// when no helper is configured, as in tests) and returns the connection
// positioned after the OK response.
func (c *Config) openHelper(ctx context.Context, op string, args any) (net.Conn, json.RawMessage, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, nil, err
	}
	req := protocol.OpRequest{Op: op, Actor: "agent", Args: raw}
	var conn net.Conn
	if c.HelperSocket == "" {
		a, b := net.Pipe()
		go c.executor().ServeRequest(b, req)
		conn = a
	} else {
		d := net.Dialer{Timeout: 5 * time.Second}
		conn, err = d.DialContext(ctx, "unix", c.HelperSocket)
		if err != nil {
			return nil, nil, err
		}
		if err := frame.WriteJSON(conn, req); err != nil {
			conn.Close()
			return nil, nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var resp protocol.OpResponse
	err = frame.ReadJSON(conn, &resp, protocol.MaxMetricsFrame)
	conn.SetReadDeadline(time.Time{})
	stop()
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if !resp.OK {
		conn.Close()
		return nil, nil, errors.New(resp.Error)
	}
	return conn, resp.Result, nil
}

func (c *Config) callHelper(ctx context.Context, op string, args, out any) error {
	conn, res, err := c.openHelper(ctx, op, args)
	if err != nil {
		return err
	}
	conn.Close()
	if out != nil {
		return json.Unmarshal(res, out)
	}
	return nil
}

// refreshContainerInfo gives the collector names, restart counts and health.
// Only attempted when this node's policy allows Docker; the helper enforces
// its own copy of the policy as well.
func (c *Config) refreshContainerInfo(ctx context.Context, col *collect.Collector) {
	if !c.Policy.AllowDocker {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var meta map[string]ops.ContainerMeta
	if err := c.callHelper(cctx, "docker.meta", struct{}{}, &meta); err != nil {
		return // Docker may simply not be installed
	}
	info := make(map[string]collect.ContainerInfo, len(meta))
	for id, m := range meta {
		info[id] = collect.ContainerInfo{Name: m.Name, Project: m.Project, State: m.State, Health: m.Health, Restarts: m.Restarts, OOMKilled: m.OOMKilled}
	}
	col.SetContainerInfo(info)
}

// ------------------------------------------------------------------ logs

const (
	logRate      = 200  // lines per second sustained
	logBurst     = 2000 // bucket size
	logBatchWait = time.Second
)

type logShipper struct {
	c      *Config
	cursor string
}

func (c *Config) cursorPath() string { return filepath.Join(c.StateDir, "logs.cursor") }

// shipLogs streams journal entries to the controller for the life of sess.
// The journal is the buffer: delivery resumes from the last acknowledged
// cursor, so disconnects lose nothing the journal still holds.
func shipLogs(ctx context.Context, sess *yamux.Session, c *Config) error {
	ls := &logShipper{c: c}
	if b, err := os.ReadFile(c.cursorPath()); err == nil {
		ls.cursor = strings.TrimSpace(string(b))
	}
	st, err := sess.OpenStream()
	if err != nil {
		return err
	}
	defer st.Close()
	if err := frame.WriteJSON(st, protocol.StreamHeader{Type: protocol.StreamLogs}); err != nil {
		return err
	}
	hctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-sess.CloseChan():
		case <-hctx.Done():
		}
		cancel()
	}()
	hc, _, err := c.openHelper(hctx, "logs.collect", map[string]string{"cursor": ls.cursor})
	if err != nil {
		return err
	}
	defer hc.Close()
	context.AfterFunc(hctx, func() { hc.Close() })

	lines := make(chan ops.LogFrame, 256)
	go func() {
		defer close(lines)
		for {
			var f ops.LogFrame
			if err := frame.ReadJSON(hc, &f, 64<<10); err != nil {
				return
			}
			select {
			case lines <- f:
			case <-hctx.Done():
				return
			}
		}
	}()

	tokens, last := float64(logBurst), time.Now()
	var seq uint64
	var batch []protocol.LogLine
	var batchCursor string
	dropped := 0
	timer := time.NewTimer(logBatchWait)
	defer timer.Stop()
	flush := func() error {
		if len(batch) == 0 && dropped == 0 {
			return nil
		}
		seq++
		b := protocol.LogBatch{Seq: seq, AgentNow: time.Now(), Lines: batch, Dropped: dropped}
		st.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := frame.WriteJSON(st, b); err != nil {
			return err
		}
		st.SetReadDeadline(time.Now().Add(30 * time.Second))
		var ack protocol.LogAck
		if err := frame.ReadJSON(st, &ack, protocol.MaxControlFrame); err != nil || ack.Ack != seq {
			return errors.New("log batch not acknowledged")
		}
		if batchCursor != "" {
			ls.cursor = batchCursor
			tmp := c.cursorPath() + ".tmp"
			if os.WriteFile(tmp, []byte(batchCursor), 0o600) == nil {
				os.Rename(tmp, c.cursorPath())
			}
		}
		batch, dropped = batch[:0], 0
		return nil
	}
	for {
		select {
		case f, ok := <-lines:
			if !ok {
				flush()
				return errors.New("log source ended")
			}
			now := time.Now()
			tokens += now.Sub(last).Seconds() * logRate
			if tokens > logBurst {
				tokens = logBurst
			}
			last = now
			batchCursor = f.Cursor // advance even past dropped lines
			if tokens < 1 && f.Line.Priority > 3 {
				dropped++ // flood: keep errors and worse, count the rest
			} else {
				tokens--
				batch = append(batch, f.Line)
			}
			if len(batch) >= protocol.MaxLogBatch {
				if err := flush(); err != nil {
					return err
				}
			}
		case <-timer.C:
			if err := flush(); err != nil {
				return err
			}
			timer.Reset(logBatchWait)
		case <-hctx.Done():
			return hctx.Err()
		}
	}
}
