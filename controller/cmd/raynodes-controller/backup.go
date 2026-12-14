package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/raynodes/raynodes/controller/backup"
	"github.com/raynodes/raynodes/controller/server"
)

// The passphrase comes from a file or the environment, never a command-line
// argument (other users can read process arguments).
func passphrase(file string) string {
	if file != "" {
		fi, err := os.Stat(file)
		if err != nil {
			fatalf("passphrase file: %v", err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			fatalf("%s must not be readable by group or others (chmod 600)", file)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			fatalf("passphrase file: %v", err)
		}
		return strings.TrimRight(string(b), "\r\n")
	}
	if p := os.Getenv("RAYNODES_BACKUP_PASSPHRASE"); p != "" {
		return p
	}
	fatalf("give the passphrase with --passphrase-file or RAYNODES_BACKUP_PASSPHRASE")
	return ""
}

func fatalf(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "raynodes-controller: "+f+"\n", a...)
	os.Exit(1)
}

func backupCmd(cmd string, args []string) {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	data := fs.String("data", env("RAYNODES_DATA", "/var/lib/raynodes"), "data directory")
	pf := fs.String("passphrase-file", "", "file holding the backup passphrase (mode 0600)")
	out := fs.String("out", "", "backup file to write (backup)")
	in := fs.String("in", "", "backup file to read (restore)")
	force := fs.Bool("force", false, "replace an existing data directory (restore; stop the controller first)")
	fs.Parse(args)
	pass := passphrase(*pf)
	if cmd == "backup" {
		if *out == "" {
			fatalf("--out is required")
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			fatalf("%v", err)
		}
		m, err := backup.Create(*data, f, pass, server.Version)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(*out)
			fatalf("backup failed: %v", err)
		}
		fmt.Printf("wrote %s (%d files, schema %d)\n", *out, len(m.Files), m.SchemaVer)
		return
	}
	if *in == "" {
		fatalf("--in is required")
	}
	f, err := os.Open(*in)
	if err != nil {
		fatalf("%v", err)
	}
	defer f.Close()
	m, err := backup.Restore(f, *data, pass, *force)
	if err != nil {
		fatalf("restore failed: %v", err)
	}
	fmt.Printf("restored backup from %s (controller %s) into %s; start the controller and existing nodes reconnect without re-enrolling\n", m.Created.Format("2006-01-02 15:04 UTC"), m.Version, *data)
}
