package ops

// storage.status reports software RAID (mdadm, from /proc/mdstat), ZFS
// pools and LVM volume groups and logical volumes. Read-only: it changes
// nothing, and a tool that is not installed is simply absent.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

func init() { rpcs["storage.status"] = storageStatus }

type StorageItem struct {
	Kind     string   `json:"kind"` // md | zpool | vg | lv
	Name     string   `json:"name"`
	Health   string   `json:"health"` // ok | degraded | rebuilding | failed | warning
	Level    string   `json:"level,omitempty"`
	Size     int64    `json:"size,omitempty"`
	Used     int64    `json:"used,omitempty"`
	Devices  []string `json:"devices,omitempty"`
	Failed   []string `json:"failed,omitempty"`
	Progress float64  `json:"progress,omitempty"` // rebuild / resync / scrub, 0-100
	Detail   string   `json:"detail,omitempty"`
}

var MdstatPath = "/proc/mdstat"

func storageStatus(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	items := []StorageItem{}
	if f, err := os.Open(MdstatPath); err == nil {
		items = append(items, parseMdstat(f)...)
		f.Close()
	}
	if _, err := exec.LookPath("zpool"); err == nil {
		if out, code, err := runCmd(ctx, "zpool", "list", "-Hp", "-o", "name,size,alloc,health"); err == nil && code == 0 {
			items = append(items, parseZpoolList(out)...)
			for i := range items {
				if items[i].Kind == "zpool" && items[i].Health != "ok" {
					if st, _, err := runCmd(ctx, "zpool", "status", "-P", items[i].Name); err == nil {
						items[i].Detail = clipLines(st, 4000)
					}
				}
			}
		}
	}
	if _, err := exec.LookPath("lvs"); err == nil {
		if out, code, err := runCmd(ctx, "vgs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "vg_name,vg_size,vg_free,vg_attr,pv_count,missing_pv_count"); err == nil && code == 0 {
			items = append(items, parseVgs(out)...)
		}
		if out, code, err := runCmd(ctx, "lvs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "lv_name,vg_name,lv_size,lv_attr,data_percent,metadata_percent,lv_health_status,sync_percent"); err == nil && code == 0 {
			items = append(items, parseLvs(out)...)
		}
	}
	return items, nil
}

func clipLines(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

var (
	mdHeadRE = regexp.MustCompile(`^(md\S+)\s*:\s*(\S+)\s+(.*)$`)
	mdMapRE  = regexp.MustCompile(`\[(\d+)/(\d+)\]\s+\[([U_]+)\]`)
	mdProgRE = regexp.MustCompile(`(recovery|resync|reshape|check)\s*=\s*([0-9.]+)%`)
)

func parseMdstat(r io.Reader) []StorageItem {
	var out []StorageItem
	sc := bufio.NewScanner(r)
	var cur *StorageItem
	for sc.Scan() {
		l := sc.Text()
		if m := mdHeadRE.FindStringSubmatch(l); m != nil {
			out = append(out, StorageItem{Kind: "md", Name: m[1], Health: "ok"})
			cur = &out[len(out)-1]
			if m[2] != "active" {
				cur.Health, cur.Detail = "failed", "array is "+m[2]
			}
			for _, d := range strings.Fields(m[3]) {
				if d == "(read-only)" || d == "(auto-read-only)" {
					continue
				}
				if !strings.Contains(d, "[") {
					cur.Level = d // raid1, raid5, linear…
					continue
				}
				name, _, _ := strings.Cut(d, "[")
				cur.Devices = append(cur.Devices, name)
				if strings.HasSuffix(d, "(F)") {
					cur.Failed = append(cur.Failed, name)
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		if strings.TrimSpace(l) == "" {
			cur = nil
			continue
		}
		if m := mdMapRE.FindStringSubmatch(l); m != nil {
			want, _ := strconv.Atoi(m[1])
			have, _ := strconv.Atoi(m[2])
			if have < want && cur.Health == "ok" {
				cur.Health = "degraded"
				cur.Detail = strconv.Itoa(have) + " of " + strconv.Itoa(want) + " devices working [" + m[3] + "]"
			}
			if f := strings.Fields(l); len(f) > 0 {
				if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
					cur.Size = n * 1024 // 1 KiB blocks
				}
			}
		}
		if m := mdProgRE.FindStringSubmatch(l); m != nil {
			cur.Progress, _ = strconv.ParseFloat(m[2], 64)
			if m[1] == "recovery" || m[1] == "reshape" {
				cur.Health = "rebuilding"
			}
			cur.Detail = strings.TrimSpace(cur.Detail + " " + m[1] + " " + m[2] + "%")
		}
		if len(cur.Failed) > 0 && cur.Health == "ok" {
			cur.Health = "degraded"
		}
	}
	return out
}

func parseZpoolList(out string) []StorageItem {
	var items []StorageItem
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 4 {
			continue
		}
		it := StorageItem{Kind: "zpool", Name: f[0]}
		it.Size, _ = strconv.ParseInt(f[1], 10, 64)
		it.Used, _ = strconv.ParseInt(f[2], 10, 64)
		switch f[3] {
		case "ONLINE":
			it.Health = "ok"
		case "DEGRADED":
			it.Health = "degraded"
		default: // FAULTED, OFFLINE, UNAVAIL, REMOVED, SUSPENDED
			it.Health = "failed"
		}
		it.Detail = f[3]
		items = append(items, it)
	}
	return items
}

type lvmReport struct {
	Report []map[string][]map[string]string `json:"report"`
}

func lvmRows(out, key string) []map[string]string {
	var r lvmReport
	if json.Unmarshal([]byte(out), &r) != nil || len(r.Report) == 0 {
		return nil
	}
	return r.Report[0][key]
}

func atoi64(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }

func parseVgs(out string) []StorageItem {
	var items []StorageItem
	for _, v := range lvmRows(out, "vg") {
		it := StorageItem{Kind: "vg", Name: v["vg_name"], Health: "ok", Size: atoi64(v["vg_size"])}
		it.Used = it.Size - atoi64(v["vg_free"])
		if atoi64(v["missing_pv_count"]) > 0 || (len(v["vg_attr"]) >= 4 && v["vg_attr"][3] == 'p') {
			it.Health, it.Detail = "degraded", v["missing_pv_count"]+" physical volume(s) missing"
		}
		items = append(items, it)
	}
	return items
}

func parseLvs(out string) []StorageItem {
	var items []StorageItem
	for _, v := range lvmRows(out, "lv") {
		it := StorageItem{Kind: "lv", Name: v["vg_name"] + "/" + v["lv_name"], Health: "ok", Size: atoi64(v["lv_size"])}
		attr := v["lv_attr"]
		if h := v["lv_health_status"]; h != "" {
			it.Health, it.Detail = "degraded", h // partial, refresh needed, mismatches exist
		}
		if len(attr) >= 9 && attr[8] == 'p' {
			it.Health, it.Detail = "degraded", "partial: devices missing"
		}
		if dp, err := strconv.ParseFloat(v["data_percent"], 64); err == nil && len(attr) > 0 && attr[0] == 't' {
			it.Level = "thin pool"
			it.Used = int64(float64(it.Size) * dp / 100)
			mp, _ := strconv.ParseFloat(v["metadata_percent"], 64)
			if (dp >= 90 || mp >= 90) && it.Health == "ok" {
				it.Health, it.Detail = "warning", "thin pool "+v["data_percent"]+"% data, "+v["metadata_percent"]+"% metadata used"
			}
		}
		if sp, err := strconv.ParseFloat(v["sync_percent"], 64); err == nil && sp < 100 && len(attr) > 0 && (attr[0] == 'r' || attr[0] == 'm') {
			it.Progress = sp
			if it.Health == "ok" {
				it.Health = "rebuilding"
			}
		}
		items = append(items, it)
	}
	return items
}
