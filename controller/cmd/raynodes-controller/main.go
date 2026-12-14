// Command raynodes-controller runs the RayNodes management controller.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/raynodes/raynodes/controller/auth"
	"github.com/raynodes/raynodes/controller/server"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/web"
	"golang.org/x/term"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "admin":
		admin(os.Args[2:])
	case "fingerprint":
		fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
		data := fs.String("data", env("RAYNODES_DATA", "/var/lib/raynodes"), "data directory")
		fs.Parse(os.Args[2:])
		s := mustServer(*data, "")
		fmt.Println(s.CA.Fingerprint())
		s.Close()
	case "backup", "restore":
		backupCmd(os.Args[1], os.Args[2:])
	case "version":
		fmt.Println(server.Version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: raynodes-controller serve|admin create|fingerprint|backup|restore|version")
	os.Exit(2)
}

func mustServer(data, origin string) *server.Server {
	s, err := server.New(server.Config{DataDir: data, PublicOrigin: origin, SecureCookies: true, WebFS: webFS()})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	return s
}

func webFS() fs.FS {
	sub, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}

func serve(args []string) {
	f := flag.NewFlagSet("serve", flag.ExitOnError)
	data := f.String("data", env("RAYNODES_DATA", "/var/lib/raynodes"), "data directory")
	listen := f.String("listen", env("RAYNODES_LISTEN", "127.0.0.1:8443"), "listen address (keep on localhost; expose via Cloudflare Tunnel)")
	origin := f.String("public-origin", env("RAYNODES_PUBLIC_ORIGIN", ""), "dashboard origin, e.g. https://management.example.com")
	agentURL := f.String("agent-url", env("RAYNODES_AGENT_URL", ""), "public agent URL, e.g. https://nodes.example.com")
	retention := f.Duration("metrics-retention", 7*24*time.Hour, "metrics history retention")
	f.Parse(args)
	if *origin == "" || !(strings.HasPrefix(*origin, "https://") || strings.HasPrefix(*origin, "http://localhost:")) {
		fmt.Fprintln(os.Stderr, "error: --public-origin (https://...) is required")
		os.Exit(2)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	s, err := server.New(server.Config{DataDir: *data, PublicOrigin: *origin, AgentURL: *agentURL, SecureCookies: true, MetricsRetention: *retention, WebFS: webFS(), Logger: log})
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s.Start(ctx)
	hs := &http.Server{Addr: *listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
	go func() {
		<-ctx.Done()
		sctx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		hs.Shutdown(sctx)
	}()
	log.Info("controller listening", "addr", *listen, "ca_fingerprint", s.CA.Fingerprint(), "version", server.Version)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("listen failed", "err", err)
		os.Exit(1)
	}
	s.Close()
}

func readPassword(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, _ := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b)
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

func admin(args []string) {
	if len(args) < 1 || args[0] != "create" {
		usage()
	}
	f := flag.NewFlagSet("admin create", flag.ExitOnError)
	data := f.String("data", env("RAYNODES_DATA", "/var/lib/raynodes"), "data directory")
	user := f.String("username", "admin", "username")
	role := f.String("role", "admin", "admin|operator|viewer")
	f.Parse(args[1:])
	pw := readPassword("Password (min 12 chars): ")
	if term.IsTerminal(int(os.Stdin.Fd())) && readPassword("Confirm password: ") != pw {
		fmt.Fprintln(os.Stderr, "passwords do not match")
		os.Exit(1)
	}
	h, err := auth.HashPassword(pw, auth.DefaultParams)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	s := mustServer(*data, "")
	defer s.Close()
	if err := s.Store.CreateUser(*user, h, *role); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	s.Store.Audit(storeEntry(*user))
	fmt.Fprintf(os.Stderr, "User %q created with role %s.\n", *user, *role)
}

func storeEntry(u string) store.AuditEntry {
	return store.AuditEntry{TS: time.Now(), Actor: "cli", Action: "user.create", Target: u, Outcome: "success", IP: "local"}
}
