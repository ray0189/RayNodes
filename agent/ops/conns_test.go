package ops

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectConnectionsFixture(t *testing.T) {
	root := t.TempDir()
	w := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(s), 0o644)
	}
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	// 10.0.0.5 listens on 5432; two clients from 10.0.0.9; one outbound to 10.0.0.7:443; a TIME_WAIT that must be ignored.
	w("net/tcp", hdr+
		"   0: 0500000A:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"+
		"   1: 0500000A:1538 0900000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 11 1\n"+
		"   2: 0500000A:1538 0900000A:C351 01 00000000:00000000 00:00000000 00000000     0        0 12 1\n"+
		"   3: 0500000A:D000 0700000A:01BB 01 00000000:00000000 00:00000000 00000000     0        0 21 1\n"+
		"   4: 0500000A:D001 0700000A:01BB 06 00000000:00000000 00:00000000 00000000     0        0 0 1\n")
	w("200/comm", "postgres\n")
	w("300/comm", "curl\n")
	os.MkdirAll(filepath.Join(root, "200/fd"), 0o755)
	os.MkdirAll(filepath.Join(root, "300/fd"), 0o755)
	os.Symlink("socket:[1]", filepath.Join(root, "200/fd/3"))
	os.Symlink("socket:[11]", filepath.Join(root, "200/fd/4"))
	os.Symlink("socket:[12]", filepath.Join(root, "200/fd/5"))
	os.Symlink("socket:[21]", filepath.Join(root, "300/fd/3"))
	old := procRoot
	procRoot = root
	defer func() { procRoot = old }()
	s, err := collectConnections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Sockets != 3 || len(s.Edges) != 2 || len(s.LocalIPs) != 1 || s.LocalIPs[0] != "10.0.0.5" {
		t.Fatalf("%+v", s)
	}
	in, out := s.Edges[0], s.Edges[1]
	if in.Dir != "in" || in.Process != "postgres" || in.LocalPort != 5432 || in.RemoteIP != "10.0.0.9" || in.Count != 2 || in.RemotePort != 0 {
		t.Fatalf("inbound %+v", in)
	}
	if out.Dir != "out" || out.Process != "curl" || out.RemotePort != 443 || out.RemoteIP != "10.0.0.7" || out.LocalPort != 0 {
		t.Fatalf("outbound %+v", out)
	}
}
