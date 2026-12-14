package integration

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

var eicar = []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)

func (e *env) enableModules(ids ...string) {
	var mods []struct {
		ID      string
		Enabled bool
	}
	e.call("GET", "/api/modules", nil, &mods)
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	disabled := []string{}
	for _, m := range mods {
		if !m.Enabled && !want[m.ID] {
			disabled = append(disabled, m.ID)
		}
	}
	if c := e.call("POST", "/api/modules", map[string]any{"disabled": disabled, "password": adminPW}, nil); c != 200 {
		e.t.Fatalf("enable modules: %d", c)
	}
}

// Full chain with real ClamAV: needs Linux, root and clamscan.
func TestAntivirusEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs Linux and root")
	}
	if _, err := exec.LookPath("clamscan"); err != nil {
		t.Skip("clamscan not installed")
	}
	dir := t.TempDir()
	sum := md5.Sum(eicar)
	ops.ClamDB = filepath.Join(dir, "test.hdb")
	os.WriteFile(ops.ClamDB, []byte(fmt.Sprintf("%s:%d:RayNodes.Test.EICAR\n", hex.EncodeToString(sum[:]), len(eicar))), 0o644)
	ops.QuarantineDir = filepath.Join(dir, "q")
	defer func() { ops.ClamDB = ""; ops.QuarantineDir = "/var/lib/raynodes/quarantine" }()
	data := filepath.Join(dir, "srv")
	os.MkdirAll(data, 0o755)
	bad := filepath.Join(data, "upload.bin")
	os.WriteFile(bad, eicar, 0o644)
	os.WriteFile(filepath.Join(data, "ok.txt"), []byte("fine"), 0o644)

	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	id, _ := e.node(ctx, "web-1", ops.Policy{AllowAntivirus: true})
	noav, _ := e.node(ctx, "db-1", ops.Policy{})
	e.enableModules("antivirus")

	if c := e.call("POST", "/api/av/policies", map[string]any{"node_id": id, "paths": []string{data}, "max_file_mib": 50, "auto_quarantine": true}, nil); c != 401 {
		t.Fatalf("policy without password: %d", c)
	}
	if c := e.call("POST", "/api/av/policies", map[string]any{"node_id": id, "paths": []string{data}, "max_file_mib": 50, "auto_quarantine": true, "password": adminPW}, nil); c != 200 {
		t.Fatalf("policy: %d", c)
	}
	if c := e.call("POST", "/api/av/scan", map[string]any{"node": id}, nil); c != 200 {
		t.Fatalf("scan: %d", c)
	}
	var res struct {
		Scans []struct {
			NodeID         string `json:"node_id"`
			Status, Detail string
			Detections     []struct{ Path, Signature, Quarantined, Error string }
		}
	}
	waitFor(t, 60*time.Second, "scan", func() bool { e.call("GET", "/api/av", nil, &res); return len(res.Scans) > 0 })
	sc := res.Scans[0]
	if sc.Status != "detected" || len(sc.Detections) != 1 || sc.Detections[0].Path != bad || sc.Detections[0].Quarantined == "" {
		t.Fatalf("%+v", sc)
	}
	if _, err := os.Lstat(bad); err == nil {
		t.Fatal("file not quarantined")
	}
	// Quarantine list, then release needs re-authentication.
	var items []struct{ ID, Path string }
	if c := e.call("GET", "/api/av/quarantine?node="+id, nil, &items); c != 200 || len(items) != 1 {
		t.Fatalf("list: %d %+v", c, items)
	}
	if c := e.call("POST", "/api/av/action", map[string]any{"node": id, "action": "release", "id": items[0].ID}, nil); c != 401 {
		t.Fatalf("release without password: %d", c)
	}
	if c := e.call("POST", "/api/av/action", map[string]any{"node": id, "action": "release", "id": items[0].ID, "password": adminPW}, nil); c != 200 {
		t.Fatalf("release: %d", c)
	}
	if b, _ := os.ReadFile(bad); string(b) != string(eicar) {
		t.Fatal("not restored")
	}
	// Manual quarantine of a clean file is refused by the device.
	if c := e.call("POST", "/api/av/action", map[string]any{"node": id, "action": "quarantine", "path": filepath.Join(data, "ok.txt"), "password": adminPW}, nil); c == 200 {
		t.Fatal("quarantined a clean file")
	}
	if _, err := os.Stat(filepath.Join(data, "ok.txt")); err != nil {
		t.Fatal("clean file touched")
	}
	// Scanning and quarantine are controller-only operations, and a
	// device without allow_antivirus refuses.
	if r := e.op(id, "av.quarantine", map[string]string{"path": bad}, adminPW); r.code == 200 {
		t.Fatal("av.quarantine callable as a raw op")
	}
	e.call("POST", "/api/av/policies", map[string]any{"node_id": noav, "paths": []string{data}, "max_file_mib": 50, "password": adminPW}, nil)
	if c := e.call("POST", "/api/av/scan", map[string]any{"node": noav}, nil); c != 200 {
		t.Fatalf("queue refused scan: %d", c)
	}
	defer func() {
		if t.Failed() {
			var js []map[string]any
			e.call("GET", "/api/jobs", nil, &js)
			t.Logf("jobs: %v", js)
			t.Logf("scans: %+v", res.Scans)
		}
	}()
	waitFor(t, 60*time.Second, "refused scan", func() bool {
		e.call("GET", "/api/av", nil, &res)
		for _, s := range res.Scans {
			if s.NodeID == noav && s.Status == "failed" && strings.Contains(s.Detail, "policy") {
				return true
			}
		}
		return false
	})
}
