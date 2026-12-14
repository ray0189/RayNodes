package vulns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCVSS3(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
		"CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N": 4.7,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, // reflected XSS (spec example)
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": 0,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
	} {
		got, err := CVSS3(v)
		if err != nil || got != want {
			t.Errorf("%s = %v (%v), want %v", v, got, err, want)
		}
	}
	for _, bad := range []string{"", "CVSS:2.0/AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H"} {
		if _, err := CVSS3(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestEcosystem(t *testing.T) {
	for _, c := range [][4]string{
		{"debian", "12", "", "Debian:12"}, {"ubuntu", "24.04", "Ubuntu 24.04.1 LTS", "Ubuntu:24.04:LTS"},
		{"ubuntu", "24.10", "Ubuntu 24.10", "Ubuntu:24.10"}, {"alpine", "3.20.3", "", "Alpine:v3.20"},
		{"fedora", "40", "", ""}, {"debian", "12;rm -rf", "", ""},
	} {
		if got := Ecosystem(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%v = %q", c, got)
		}
	}
}

func TestClient(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var body struct {
				Queries []struct {
					Version   string
					Package   map[string]string
					PageToken string `json:"page_token"`
				}
			}
			json.NewDecoder(r.Body).Decode(&body)
			res := []map[string]any{}
			for _, q := range body.Queries {
				switch {
				case q.Package["name"] == "curl" && q.PageToken == "":
					res = append(res, map[string]any{"vulns": []map[string]string{{"id": "DEBIAN-CVE-1"}, {"id": "bad id/../x"}}, "next_page_token": "p2"})
				case q.Package["name"] == "curl":
					res = append(res, map[string]any{"vulns": []map[string]string{{"id": "DEBIAN-CVE-2"}}})
				default:
					res = append(res, map[string]any{})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"results": res})
		case "/v1/vulns/DEBIAN-CVE-1":
			w.Write([]byte(`{"id":"DEBIAN-CVE-1","upstream":["CVE-2023-38545"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"name":"curl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.88.1-10+deb12u4"}]}]},
			{"package":{"name":"curl","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.3.0-3"}]}]}]}`))
		case "/v1/vulns/OTHER":
			w.Write([]byte(`{"id":"SOMETHING-ELSE"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer ts.Close()
	c := New(ts.URL)
	ids, err := c.QueryBatch(context.Background(), "Debian:12", []Query{{"curl", "7.88.1-10"}, {"zlib", "1"}})
	if err != nil || len(ids) != 2 || len(ids[0]) != 2 || ids[0][1] != "DEBIAN-CVE-2" || len(ids[1]) != 0 {
		t.Fatalf("%v %v", ids, err)
	}
	v, err := c.Get(context.Background(), "DEBIAN-CVE-1")
	if err != nil {
		t.Fatal(err)
	}
	if f := v.Fixed("Debian:12", "curl"); f != "7.88.1-10+deb12u4" {
		t.Fatal(f)
	}
	if lvl, sc := v.Rate(); lvl != "critical" || sc != 9.8 {
		t.Fatal(lvl, sc)
	}
	if cv := v.CVEs(); len(cv) != 1 || cv[0] != "CVE-2023-38545" {
		t.Fatal(cv)
	}
	if _, err := c.Get(context.Background(), "OTHER"); err == nil {
		t.Fatal("accepted a mismatched record")
	}
	if _, err := c.Get(context.Background(), "../etc"); err == nil {
		t.Fatal("accepted an invalid id")
	}
}
