package ops

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os/exec"
	"sync"

	"github.com/creack/pty"
	"github.com/raynodes/raynodes/protocol"
)

func init() { streams["terminal"] = terminal }

func terminal(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	var a protocol.TermResizeMsg
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	cmd := &exec.Cmd{Path: "SHELL"}
	if err := e.asUser(cmd); err != nil {
		return nil, nil, err
	}
	return nil, func(conn net.Conn) error {
		size := &pty.Winsize{Cols: clamp(a.Cols, 80), Rows: clamp(a.Rows, 24)}
		f, err := pty.StartWithSize(cmd, size)
		if err != nil {
			protocol.WriteTermFrame(conn, protocol.TermData, []byte("failed to start shell: "+err.Error()+"\r\n"))
			return err
		}
		var once sync.Once
		done := func() {
			once.Do(func() {
				f.Close()
				if cmd.Process != nil {
					cmd.Process.Kill()
				}
			})
		}
		defer done()
		go func() { // pty -> conn
			buf := make([]byte, 16<<10)
			for {
				n, err := f.Read(buf)
				if n > 0 && protocol.WriteTermFrame(conn, protocol.TermData, buf[:n]) != nil {
					break
				}
				if err != nil {
					break
				}
			}
			conn.Close()
			done()
		}()
		for { // conn -> pty
			t, p, err := protocol.ReadTermFrame(conn)
			if err != nil {
				break
			}
			switch t {
			case protocol.TermData:
				if _, err := f.Write(p); err != nil {
					return nil
				}
			case protocol.TermResize:
				var r protocol.TermResizeMsg
				if json.Unmarshal(p, &r) == nil {
					pty.Setsize(f, &pty.Winsize{Cols: clamp(r.Cols, 80), Rows: clamp(r.Rows, 24)})
				}
			}
		}
		_ = io.EOF
		cmd.Wait()
		return nil
	}, nil
}

func clamp(v, def uint16) uint16 {
	if v == 0 || v > 1000 {
		return def
	}
	return v
}
