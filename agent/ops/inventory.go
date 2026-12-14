package ops

// pkg.inventory lists installed packages by reading the package managers'
// own databases (dpkg status, apk installed); it runs no commands and
// changes nothing.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
)

func init() { rpcs["pkg.inventory"] = pkgInventory }

const maxInventory = 20000

type InstalledPkg struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

type Inventory struct {
	OSID      string         `json:"os_id"`
	OSVersion string         `json:"os_version"`
	OSPretty  string         `json:"os_pretty"`
	Manager   string         `json:"manager"` // dpkg | apk | ""
	Packages  []InstalledPkg `json:"packages"`
	Truncated bool           `json:"truncated,omitempty"`
}

// InventoryRoot is the filesystem root the inventory is read from (tests).
var InventoryRoot = "/"

func pkgInventory(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	inv := Inventory{Packages: []InstalledPkg{}}
	if f, err := os.Open(InventoryRoot + "etc/os-release"); err == nil {
		inv.OSID, inv.OSVersion, inv.OSPretty = parseOSRelease(f)
		f.Close()
	}
	if f, err := os.Open(InventoryRoot + "var/lib/dpkg/status"); err == nil {
		defer f.Close()
		inv.Manager = "dpkg"
		inv.Packages, inv.Truncated = parseDpkgStatus(f)
		return inv, nil
	}
	if f, err := os.Open(InventoryRoot + "lib/apk/db/installed"); err == nil {
		defer f.Close()
		inv.Manager = "apk"
		inv.Packages, inv.Truncated = parseApkInstalled(f)
		return inv, nil
	}
	if inv.OSID == "" {
		return nil, errors.New("not a Linux system with dpkg or apk")
	}
	return inv, nil // rpm and others: listed as unsupported by the controller
}

func parseOSRelease(r io.Reader) (id, version, pretty string) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		case "PRETTY_NAME":
			pretty = v
		}
	}
	return
}

func parseDpkgStatus(r io.Reader) ([]InstalledPkg, bool) {
	out := []InstalledPkg{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var cur InstalledPkg
	installed := false
	flush := func() bool {
		if cur.Name != "" && cur.Version != "" && installed {
			if cur.Source == "" {
				cur.Source = cur.Name
			}
			if cur.SourceVersion == "" {
				cur.SourceVersion = cur.Version
			}
			if len(out) >= maxInventory {
				return false
			}
			out = append(out, cur)
		}
		cur, installed = InstalledPkg{}, false
		return true
	}
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			if !flush() {
				return out, true
			}
			continue
		}
		k, v, ok := strings.Cut(l, ": ")
		if !ok || strings.HasPrefix(l, " ") {
			continue
		}
		switch k {
		case "Package":
			cur.Name = v
		case "Version":
			cur.Version = v
		case "Status":
			installed = strings.HasSuffix(v, " installed")
		case "Source":
			name, ver, hasVer := strings.Cut(v, " (")
			cur.Source = name
			if hasVer {
				cur.SourceVersion = strings.TrimSuffix(ver, ")")
			}
		}
	}
	if !flush() {
		return out, true
	}
	return out, false
}

func parseApkInstalled(r io.Reader) ([]InstalledPkg, bool) {
	out := []InstalledPkg{}
	sc := bufio.NewScanner(r)
	var cur InstalledPkg
	flush := func() bool {
		if cur.Name != "" && cur.Version != "" {
			if cur.Source == "" {
				cur.Source = cur.Name
			}
			cur.SourceVersion = cur.Version
			if len(out) >= maxInventory {
				return false
			}
			out = append(out, cur)
		}
		cur = InstalledPkg{}
		return true
	}
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			if !flush() {
				return out, true
			}
			continue
		}
		if len(l) < 2 || l[1] != ':' {
			continue
		}
		switch l[0] {
		case 'P':
			cur.Name = l[2:]
		case 'V':
			cur.Version = l[2:]
		case 'o':
			cur.Source = l[2:]
		}
	}
	return out, !flush()
}
