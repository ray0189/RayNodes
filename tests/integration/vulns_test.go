package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
	"github.com/raynodes/raynodes/controller/server"
)

func TestVulnScanAgainstOSV(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.MkdirAll(filepath.Join(root, "var/lib/dpkg"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n"), 0o644)
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(`Package: curl
Status: install ok installed
Version: 7.88.1-10

Package: libcurl4
Status: install ok installed
Source: curl
Version: 7.88.1-10

Package: evil
Status: install ok installed
Version: 1;$(reboot)

Package: zlib1g
Status: install ok installed
Source: zlib (1:1.2.13.dfsg-1)
Version: 1:1.2.13.dfsg-1
`), 0o644)
	ops.InventoryRoot = root + "/"
	defer func() { ops.InventoryRoot = "/" }()

	var mu sync.Mutex
	var sent []string
	osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = append(sent, r.URL.Path+" "+string(b))
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/querybatch":
			var body struct {
				Queries []struct{ Package map[string]string }
			}
			json.Unmarshal(b, &body)
			res := []map[string]any{}
			for _, q := range body.Queries {
				if q.Package["name"] == "curl" && q.Package["ecosystem"] == "Debian:12" {
					res = append(res, map[string]any{"vulns": []map[string]string{{"id": "DEBIAN-CVE-2023-38545"}}})
				} else {
					res = append(res, map[string]any{})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"results": res})
		case "/v1/vulns/DEBIAN-CVE-2023-38545":
			w.Write([]byte(`{"id":"DEBIAN-CVE-2023-38545","upstream":["CVE-2023-38545"],"details":"SOCKS5 heap buffer overflow","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"name":"curl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.88.1-10+deb12u4"}]}]}]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer osv.Close()

	e := newEnvCfg(t, func(c *server.Config) { c.OSVURL = osv.URL })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.RunJobs(ctx)
	id, _ := e.node(ctx, "web-1", ops.Policy{})

	// Opt-in: off until an administrator enables it.
	if c := e.call("POST", "/api/vulns/scan", map[string]string{"node": id}, nil); c != 404 {
		t.Fatalf("scan with the module off: %d", c)
	}
	var mods []struct {
		ID      string
		Enabled bool
	}
	e.call("GET", "/api/modules", nil, &mods)
	disabled := []string{}
	for _, m := range mods {
		if !m.Enabled && m.ID != "vulns" {
			disabled = append(disabled, m.ID)
		}
	}
	if c := e.call("POST", "/api/modules", map[string]any{"disabled": disabled, "password": adminPW}, nil); c != 200 {
		t.Fatalf("enable: %d", c)
	}
	var jobs []struct{ ID int64 }
	if c := e.call("POST", "/api/vulns/scan", map[string]string{"node": id}, &jobs); c != 200 || len(jobs) != 1 {
		t.Fatalf("scan: %d", c)
	}
	var res struct {
		Scans []struct {
			Status, Ecosystem  string
			Packages, Findings int
		}
		Findings []struct {
			Source, Version, VulnID, Severity, Fixed, Summary string
			CVEs, Pkgs                                        []string
			Score                                             float64
		}
	}
	waitFor(t, 30*time.Second, "scan", func() bool {
		e.call("GET", "/api/vulns", nil, &res)
		return len(res.Scans) == 1
	})
	if res.Scans[0].Status != "ok" || res.Scans[0].Ecosystem != "Debian:12" || res.Scans[0].Packages != 4 || len(res.Findings) != 1 {
		t.Fatalf("%+v", res)
	}
	f := res.Findings[0]
	if f.Source != "curl" || f.Severity != "critical" || f.Score != 9.8 || f.Fixed != "7.88.1-10+deb12u4" || f.CVEs[0] != "CVE-2023-38545" || strings.Join(f.Pkgs, ",") != "curl,libcurl4" || f.Summary == "" {
		t.Fatalf("%+v", f)
	}
	// Only names, versions and the release left the controller; the
	// malformed package never did; nothing identifies the device.
	mu.Lock()
	all := strings.Join(sent, "\n")
	mu.Unlock()
	if strings.Contains(all, "reboot") || strings.Contains(all, "web-1") || strings.Contains(all, id) {
		t.Fatalf("leaked to OSV: %s", all)
	}
	if !strings.Contains(all, `"name":"zlib"`) || !strings.Contains(all, "1:1.2.13.dfsg-1") {
		t.Fatalf("source package not queried: %s", all)
	}
	// A second scan does not raise the same findings as new.
	e.call("POST", "/api/vulns/scan", map[string]string{"node": id}, &jobs)
	waitFor(t, 30*time.Second, "second scan", func() bool {
		var all []struct {
			ID            int64
			State, Result string
		}
		e.call("GET", "/api/jobs", nil, &all)
		for _, j := range all {
			if j.ID == jobs[0].ID && j.State == "succeeded" {
				return strings.Contains(j.Result, "0 new")
			}
		}
		return false
	})
}
