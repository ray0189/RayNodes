package ops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

const maxOutput = 1 << 20

type cappedBuf struct {
	bytes.Buffer
	truncated bool
}

func (c *cappedBuf) Write(p []byte) (int, error) {
	if room := maxOutput - c.Len(); room > 0 {
		if len(p) > room {
			c.Buffer.Write(p[:room])
			c.truncated = true
		} else {
			c.Buffer.Write(p)
		}
	} else {
		c.truncated = true
	}
	return len(p), nil
}

// runCmd runs a fixed argv (no shell) and returns combined output.
func runCmd(ctx context.Context, name string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = baseEnv()
	var out cappedBuf
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code, err = ee.ExitCode(), nil
	}
	return out.String(), code, err
}

func baseEnv() []string {
	return []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8"}
}

// asUser configures cmd to run as the policy's terminal user when privileged.
func (e *Executor) asUser(cmd *exec.Cmd) error {
	home, shell := os.Getenv("HOME"), "/bin/sh"
	if e.Privileged {
		name := e.Policy.TerminalUser
		if name == "" {
			return errors.New("terminal_user is not configured in node policy")
		}
		u, err := user.Lookup(name)
		if err != nil {
			return err
		}
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, Setsid: true}
		home = u.HomeDir
		shell = loginShell(name)
		cmd.Env = append(baseEnv(), "HOME="+home, "USER="+name, "LOGNAME="+name, "SHELL="+shell, "TERM=xterm-256color")
	} else {
		if s := os.Getenv("SHELL"); s != "" {
			shell = s
		}
		cmd.Env = append(baseEnv(), "HOME="+home, "SHELL="+shell, "TERM=xterm-256color")
	}
	// A user without a home directory (nobody, service accounts) starts in /.
	if fi, err := os.Stat(home); home == "" || err != nil || !fi.IsDir() {
		home = "/"
	}
	cmd.Dir = home
	if cmd.Path == "" || cmd.Path == "SHELL" {
		cmd.Path = shell
		cmd.Args = []string{"-" + baseName(shell)}
	}
	return nil
}

func baseName(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

func loginShell(name string) string {
	b, err := os.ReadFile("/etc/passwd")
	if err == nil {
		for _, line := range bytes.Split(b, []byte("\n")) {
			f := bytes.Split(line, []byte(":"))
			if len(f) == 7 && string(f[0]) == name && len(f[6]) > 0 {
				s := string(f[6])
				if s != "/usr/sbin/nologin" && s != "/bin/false" {
					return s
				}
			}
		}
	}
	return "/bin/sh"
}

// streamCmd runs argv with output streamed to w; closing w's reader cancels.
func streamCmd(ctx context.Context, w io.Writer, env []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(baseEnv(), env...)
	cmd.Stdout, cmd.Stderr = w, w
	err := cmd.Run()
	if err != nil {
		fmt.Fprintf(w, "\n[exit: %v]\n", err)
	} else {
		fmt.Fprintf(w, "\n[exit: 0]\n")
	}
	return err
}
