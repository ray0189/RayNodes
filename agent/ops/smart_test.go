package ops

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiskSmartParsesATAAndNVMe(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
*--scan-open*) echo '{"devices":[{"name":"/dev/sda","type":"sat"},{"name":"/dev/nvme0","type":"nvme"},{"name":"/dev/x;rm","type":"sat"}]}' ;;
*/dev/sda*) echo '{"model_name":"HDD1","smart_status":{"passed":true},"temperature":{"current":34},"power_on_time":{"hours":4800},"ata_smart_attributes":{"table":[{"id":5,"raw":{"value":2}},{"id":197,"raw":{"value":0}}]}}'; exit 4 ;;
*/dev/nvme0*) echo '{"model_name":"NVME1","smart_status":{"passed":false},"nvme_smart_health_information_log":{"critical_warning":1,"percentage_used":91,"media_errors":3}}' ;;
esac
`
	os.WriteFile(filepath.Join(dir, "smartctl"), []byte(script), 0o755)
	t.Setenv("PATH", dir)
	res, err := diskSmart(t.Context(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := res.(map[string]any)
	ds := m["disks"].([]smartDisk)
	if len(ds) != 2 {
		t.Fatalf("unsafe device name must be skipped: %+v", ds)
	}
	if ds[0].Model != "HDD1" || !*ds[0].Passed || *ds[0].Reallocated != 2 || *ds[0].PowerOnHours != 4800 {
		t.Fatalf("ata: %+v", ds[0])
	}
	if *ds[1].Passed || *ds[1].PercentUsed != 91 || *ds[1].MediaErrors != 3 {
		t.Fatalf("nvme: %+v", ds[1])
	}
	t.Setenv("PATH", t.TempDir())
	res, _ = diskSmart(t.Context(), nil, nil)
	if res.(map[string]any)["available"] != false {
		t.Fatal("missing smartctl must report unavailable")
	}
}
