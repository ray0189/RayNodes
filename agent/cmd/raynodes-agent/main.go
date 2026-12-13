// Command raynodes-agent is the RayNodes node agent.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/raynodes/raynodes/agent/agentcore"
	"github.com/raynodes/raynodes/security/identity"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch os.Args[1] {
	case "enrol", "enroll":
		f := flag.NewFlagSet("enrol", flag.ExitOnError)
		cfgPath := f.String("config", "/etc/raynodes/agent.json", "agent config")
		url := f.String("controller", "", "controller agent URL (overrides config)")
		fp := f.String("fingerprint", "", "controller CA fingerprint (overrides config)")
		tokenStdin := f.Bool("token-stdin", false, "read a pre-authorised install token from stdin (never pass it as an argument)")
		f.Parse(os.Args[2:])
		c := load(*cfgPath)
		if *url != "" {
			c.ControllerURL = *url
		}
		if *fp != "" {
			c.CAFingerprint = *fp
		}
		if agentcore.Enrolled(c) {
			fatal(errors.New("node is already enrolled; remove the state directory to re-enrol"))
		}
		token := ""
		if *tokenStdin {
			line, err := bufio.NewReader(io.LimitReader(os.Stdin, 256)).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				fatal(err)
			}
			token = strings.TrimSpace(line)
			if token == "" {
				fatal(errors.New("no token on stdin"))
			}
			fmt.Println("Controller identity will be verified against the pinned CA fingerprint...")
		}
		id, err := agentcore.Enrol(ctx, c, token, func(ci agentcore.CodeInfo) {
			fmt.Printf("\nController reachable\nController identity verified (pinned CA fingerprint)\nCryptographic identity generated\nSecure enrolment session established\n\n")
			fmt.Printf("Your pairing code:\n\n    %s\n\n", ci.Code)
			fmt.Printf("Node fingerprint (compare in the dashboard):\n    %s\n\n", ci.NodeFingerprint)
			fmt.Printf("Open the management dashboard, select Add Device and enter this code.\nThe code expires at %s.\n\nWaiting for administrator approval...\n", ci.ExpiresAt.Local().Format(time.Kitchen))
		})
		if err != nil {
			if token != "" && errors.Is(err, agentcore.ErrDenied) {
				fatal(errors.New("install command rejected: it has expired, was already used, or was not issued by this controller"))
			}
			fatal(err)
		}
		fmt.Printf("\nApproved. Node ID: %s\n", id)
	case "run":
		f := flag.NewFlagSet("run", flag.ExitOnError)
		cfgPath := f.String("config", "/etc/raynodes/agent.json", "agent config")
		f.Parse(os.Args[2:])
		c := load(*cfgPath)
		c.Logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
		if err := agentcore.Run(ctx, c); err != nil && !errors.Is(err, context.Canceled) {
			fatal(err)
		}
	case "helper":
		f := flag.NewFlagSet("helper", flag.ExitOnError)
		cfgPath := f.String("config", "/etc/raynodes/agent.json", "agent config (root-owned)")
		f.Parse(os.Args[2:])
		c := load(*cfgPath)
		c.Logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
		if err := agentcore.RunHelper(ctx, *cfgPath, c); err != nil {
			fatal(err)
		}
	case "fingerprint":
		f := flag.NewFlagSet("fingerprint", flag.ExitOnError)
		cfgPath := f.String("config", "/etc/raynodes/agent.json", "agent config")
		f.Parse(os.Args[2:])
		c := load(*cfgPath)
		k, err := identity.LoadPrivateKey(c.StateDir + "/node.key")
		if err != nil {
			fatal(err)
		}
		fp, _ := identity.Fingerprint(k.Public())
		fmt.Println(fp)
	case "version":
		fmt.Println(agentcore.Version)
	default:
		usage()
	}
}

func load(p string) *agentcore.Config {
	c, err := agentcore.LoadConfig(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &agentcore.Config{}
		}
		fatal(err)
	}
	return c
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: raynodes-agent enrol|run|helper|fingerprint|version [--config /etc/raynodes/agent.json]")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
