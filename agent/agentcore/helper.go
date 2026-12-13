package agentcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/raynodes/raynodes/agent/ops"
)

// Build-time release verification settings (set via -ldflags).
var (
	ReleaseRepo   = ""
	ReleasePubKey = ""
)

// RunHelper serves the privileged operations socket. It re-reads and
// enforces node policy itself and accepts connections only from the agent's
// own unprivileged user.
func RunHelper(ctx context.Context, configPath string, c *Config) error {
	c.defaults()
	if c.HelperSocket == "" {
		return errors.New("helper_socket is not configured")
	}
	if os.Geteuid() == 0 {
		fi, err := os.Stat(configPath)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be owned by root and not group/world-writable", configPath)
		}
	}
	agentUser, err := user.Lookup("raynodes")
	if err != nil && os.Geteuid() == 0 {
		return fmt.Errorf("agent user: %w", err)
	}
	allowUID := -1
	gid := -1
	if agentUser != nil {
		allowUID, _ = strconv.Atoi(agentUser.Uid)
		gid, _ = strconv.Atoi(agentUser.Gid)
	}
	os.Remove(c.HelperSocket)
	l, err := net.Listen("unix", c.HelperSocket)
	if err != nil {
		return err
	}
	defer l.Close()
	// Only root and the raynodes group may reach the socket. systemd's
	// RuntimeDirectory is root:root, so set the directory group here too;
	// fail closed if permissions cannot be applied.
	if err := os.Chmod(c.HelperSocket, 0o660); err != nil {
		return err
	}
	if gid >= 0 {
		dir := filepath.Dir(c.HelperSocket)
		if err := os.Chown(c.HelperSocket, 0, gid); err != nil {
			return err
		}
		if err := os.Chown(dir, 0, gid); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o750); err != nil {
			return err
		}
	}
	go func() { <-ctx.Done(); l.Close() }()
	ex := &ops.Executor{Policy: c.Policy, Log: c.Logger, Privileged: os.Geteuid() == 0, ReleaseRepo: ReleaseRepo, ReleasePubKey: ReleasePubKey}
	c.Logger.Info("helper listening", "socket", c.HelperSocket, "capabilities", c.Policy.Caps())
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if allowUID >= 0 {
			uid, err := peerUID(conn)
			if err != nil || (uid != allowUID && uid != 0) {
				c.Logger.Warn("rejected helper client", "uid", uid, "err", err)
				conn.Close()
				continue
			}
		}
		go ex.Serve(conn)
	}
}
