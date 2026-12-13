package ops

import (
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"time"
)

// disk.smart reports drive health via smartmontools (read-only). If
// smartctl is not installed it says so instead of guessing.

var (
	smartDevRE  = regexp.MustCompile(`^/dev/[A-Za-z0-9/_-]{1,64}$`)
	smartTypeRE = regexp.MustCompile(`^[A-Za-z0-9,_+-]{1,32}$`)
)

func init() { rpcs["disk.smart"] = diskSmart }

type smartDisk struct {
	Device       string   `json:"device"`
	Model        string   `json:"model"`
	Serial       string   `json:"serial"`
	CapacityB    uint64   `json:"capacity_bytes"`
	Passed       *bool    `json:"passed"`
	TempC        *float64 `json:"temp_c"`
	PowerOnHours *uint64  `json:"power_on_hours"`
	// ATA
	Reallocated *uint64 `json:"reallocated,omitempty"`
	Pending     *uint64 `json:"pending,omitempty"`
	Uncorrect   *uint64 `json:"uncorrectable,omitempty"`
	// NVMe
	PercentUsed *uint64 `json:"percent_used,omitempty"`
	MediaErrors *uint64 `json:"media_errors,omitempty"`
	CritWarning *uint64 `json:"critical_warning,omitempty"`
	Error       string  `json:"error,omitempty"`
}

type smartJSON struct {
	Devices []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"devices"`
	Model    string `json:"model_name"`
	Serial   string `json:"serial_number"`
	Capacity struct {
		Bytes uint64 `json:"bytes"`
	} `json:"user_capacity"`
	Status *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	Temp *struct {
		Current float64 `json:"current"`
	} `json:"temperature"`
	PowerOn *struct {
		Hours uint64 `json:"hours"`
	} `json:"power_on_time"`
	ATA *struct {
		Table []struct {
			ID  int `json:"id"`
			Raw struct {
				Value uint64 `json:"value"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	NVMe *struct {
		CriticalWarning uint64 `json:"critical_warning"`
		PercentageUsed  uint64 `json:"percentage_used"`
		MediaErrors     uint64 `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
}

func runSmart(ctx context.Context, args ...string) (*smartJSON, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// smartctl's exit status is a bitmask that is non-zero for many healthy
	// situations, so the JSON body decides success.
	out, _ := exec.CommandContext(ctx, "smartctl", append([]string{"--json=c"}, args...)...).Output()
	var j smartJSON
	if err := json.Unmarshal(out, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

func diskSmart(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if _, err := exec.LookPath("smartctl"); err != nil {
		return map[string]any{"available": false, "disks": []smartDisk{}}, nil
	}
	scan, err := runSmart(ctx, "--scan-open")
	if err != nil {
		return nil, err
	}
	disks := []smartDisk{}
	for i, d := range scan.Devices {
		if i >= 32 || !smartDevRE.MatchString(d.Name) || !smartTypeRE.MatchString(d.Type) {
			continue
		}
		sd := smartDisk{Device: d.Name}
		j, err := runSmart(ctx, "-a", "-d", d.Type, "--", d.Name)
		if err != nil {
			sd.Error = "could not read SMART data"
			disks = append(disks, sd)
			continue
		}
		sd.Model, sd.Serial, sd.CapacityB = j.Model, j.Serial, j.Capacity.Bytes
		if j.Status != nil {
			p := j.Status.Passed
			sd.Passed = &p
		}
		if j.Temp != nil && j.Temp.Current > 0 {
			t := j.Temp.Current
			sd.TempC = &t
		}
		if j.PowerOn != nil {
			h := j.PowerOn.Hours
			sd.PowerOnHours = &h
		}
		if j.ATA != nil {
			for _, a := range j.ATA.Table {
				v := a.Raw.Value
				switch a.ID {
				case 5:
					sd.Reallocated = &v
				case 197:
					sd.Pending = &v
				case 198:
					sd.Uncorrect = &v
				}
			}
		}
		if j.NVMe != nil {
			n := *j.NVMe
			sd.PercentUsed, sd.MediaErrors, sd.CritWarning = &n.PercentageUsed, &n.MediaErrors, &n.CriticalWarning
		}
		disks = append(disks, sd)
	}
	return map[string]any{"available": true, "disks": disks}, nil
}
