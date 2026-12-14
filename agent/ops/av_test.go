package ops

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
)

// The EICAR anti-malware test file (harmless, detected by every scanner).
var eicar = []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)

func TestParseClamLine(t *testing.T) {
	for l, want := range map[string]*AVDetection{
		"/srv/a b: c.txt: Eicar-Test-Signature FOUND": {"/srv/a b: c.txt", "Eicar-Test-Signature"},
		"/x: Win.Test.EICAR_HDB-1 FOUND":              {"/x", "Win.Test.EICAR_HDB-1"},
		"/x: OK":                                      nil,
		"relative: Sig FOUND":                         nil,
		"/x: bad sig; rm FOUND":                       nil,
	} {
		d, ok := parseClamLine(l)
		if (want == nil) == ok || (ok && d != *want) {
			t.Errorf("%q: %+v %v", l, d, ok)
		}
	}
	for _, bad := range []AVScanArgs{{}, {Paths: []string{"rel"}}, {Paths: []string{"/a/../b"}}, {Paths: []string{"/a"}, MaxFileMiB: -1}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// Real ClamAV: needs Linux, clamscan and root (quarantine owns files).
func TestClamAVScanQuarantineRelease(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs Linux and root")
	}
	if _, err := exec.LookPath("clamscan"); err != nil {
		t.Skip("clamscan not installed")
	}
	dir := t.TempDir()
	sum := md5.Sum(eicar)
	db := filepath.Join(dir, "test.hdb")
	os.WriteFile(db, []byte(fmt.Sprintf("%s:%d:RayNodes.Test.EICAR\n", hex.EncodeToString(sum[:]), len(eicar))), 0o644)
	ClamDB = db
	QuarantineDir = filepath.Join(dir, "q")
	defer func() { ClamDB = ""; QuarantineDir = "/var/lib/raynodes/quarantine" }()

	data := filepath.Join(dir, "data")
	os.MkdirAll(filepath.Join(data, "sub"), 0o755)
	bad := filepath.Join(data, "sub", "invoice.pdf.exe")
	os.WriteFile(bad, eicar, 0o640)
	os.Chown(bad, 1234, 5678)
	os.WriteFile(filepath.Join(data, "clean.txt"), []byte("hello"), 0o644)
	os.Symlink(bad, filepath.Join(data, "link-to-bad"))

	e := &Executor{Policy: Policy{AllowAntivirus: true}}
	res, err := runClam(context.Background(), &AVScanArgs{Paths: []string{data}}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Detections) != 1 || res.Detections[0].Path != bad || res.Detections[0].Signature != "RayNodes.Test.EICAR.UNOFFICIAL" {
		t.Fatalf("%+v", res)
	}
	// A clean file can't be quarantined.
	if _, err := avQuarantine(context.Background(), e, js(map[string]string{"path": filepath.Join(data, "clean.txt")})); err == nil || !strings.Contains(err.Error(), "does not detect") {
		t.Fatalf("clean file quarantined: %v", err)
	}
	// Nor a symlink to a detected file.
	if _, err := avQuarantine(context.Background(), e, js(map[string]string{"path": filepath.Join(data, "link-to-bad")})); err == nil {
		t.Fatal("quarantined through a symlink")
	}
	r, err := avQuarantine(context.Background(), e, js(map[string]string{"path": bad}))
	if err != nil {
		t.Fatal(err)
	}
	it := r.(QuarantineItem)
	if _, err := os.Lstat(bad); err == nil {
		t.Fatal("original still present")
	}
	if fi, err := os.Stat(filepath.Join(QuarantineDir, it.ID+".bin")); err != nil || fi.Mode().Perm() != 0 {
		t.Fatalf("quarantined copy: %v %v", fi, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(data, "sub")); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
	l, _ := avList(context.Background(), e, nil)
	if len(l.([]QuarantineItem)) != 1 {
		t.Fatal(l)
	}
	// Release refuses when something took the original path.
	os.WriteFile(bad, []byte("new"), 0o600)
	if _, err := avRelease(context.Background(), e, js(map[string]string{"id": it.ID})); err == nil {
		t.Fatal("release overwrote a file")
	}
	os.Remove(bad)
	if _, err := avRelease(context.Background(), e, js(map[string]string{"id": it.ID})); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(bad)
	fi, _ := os.Stat(bad)
	st := fi.Sys().(interface{}).(*syscallStat)
	if string(b) != string(eicar) || fi.Mode().Perm() != 0o640 || st.Uid != 1234 || st.Gid != 5678 {
		t.Fatalf("restored %q %v %d:%d", b, fi.Mode(), st.Uid, st.Gid)
	}
	for _, id := range []string{"../../etc/passwd", "ABC"} {
		if _, err := avRelease(context.Background(), e, js(map[string]string{"id": id})); err == nil {
			t.Errorf("accepted id %q", id)
		}
	}
}
