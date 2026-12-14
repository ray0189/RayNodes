package ops

import (
	"strings"
	"testing"
)

func TestParseDpkgStatus(t *testing.T) {
	st := `Package: libuuid1
Status: install ok installed
Source: util-linux (2.39.3-9ubuntu6.6)
Version: 2.39.3-9ubuntu6.6
Description: x
 continuation: not a field

Package: removed
Status: deinstall ok config-files
Version: 1.0

Package: apt
Status: install ok installed
Version: 2.8.4ubuntu0.1
`
	p, tr := parseDpkgStatus(strings.NewReader(st))
	if tr || len(p) != 2 {
		t.Fatalf("%+v", p)
	}
	if p[0] != (InstalledPkg{"libuuid1", "2.39.3-9ubuntu6.6", "util-linux", "2.39.3-9ubuntu6.6"}) || p[1] != (InstalledPkg{"apt", "2.8.4ubuntu0.1", "apt", "2.8.4ubuntu0.1"}) {
		t.Fatalf("%+v", p)
	}
	id, ver, _ := parseOSRelease(strings.NewReader("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n"))
	if id != "ubuntu" || ver != "24.04" {
		t.Fatal(id, ver)
	}
	a, _ := parseApkInstalled(strings.NewReader("P:musl\nV:1.2.5-r0\no:musl\n\nP:busybox-binsh\nV:1.36.1-r29\no:busybox\n"))
	if len(a) != 2 || a[1].Source != "busybox" {
		t.Fatalf("%+v", a)
	}
}
