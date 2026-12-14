package integration

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

func TestStorageAlertsOpenAndResolve(t *testing.T) {
	md := filepath.Join(t.TempDir(), "mdstat")
	healthy := "Personalities : [raid1]\nmd0 : active raid1 sdb1[1] sda1[0]\n      1046528 blocks super 1.2 [2/2] [UU]\n\nunused devices: <none>\n"
	degraded := "Personalities : [raid1]\nmd0 : active raid1 sdb1[1](F) sda1[0]\n      1046528 blocks super 1.2 [2/1] [U_]\n\nunused devices: <none>\n"
	os.WriteFile(md, []byte(healthy), 0o644)
	ops.MdstatPath = md
	defer func() { ops.MdstatPath = "/proc/mdstat" }()

	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, _ := e.node(ctx, "nas", ops.Policy{})
	type rep struct {
		NodeID string `json:"node_id"`
		Items  []ops.StorageItem
	}
	type inc struct {
		Title      string
		ResolvedAt *int64 `json:"resolved_at"`
		Data       struct{ Events []struct{ Key string } }
	}
	refresh := func() []rep {
		var r []rep
		if c := e.call("GET", "/api/storage?refresh="+id, nil, &r); c != 200 {
			t.Fatalf("storage: %d", c)
		}
		return r
	}
	storageInc := func() []inc {
		var all, out []inc
		e.call("GET", "/api/incidents?state=all", nil, &all)
		for _, i := range all {
			for _, ev := range i.Data.Events {
				if strings.HasPrefix(ev.Key, "storage:") {
					out = append(out, i)
					break
				}
			}
		}
		return out
	}
	r := refresh()
	if len(r) != 1 || len(r[0].Items) != 1 || r[0].Items[0].Health != "ok" || len(storageInc()) != 0 {
		t.Fatalf("healthy: %+v", r)
	}
	os.WriteFile(md, []byte(degraded), 0o644)
	r = refresh()
	if r[0].Items[0].Health != "degraded" || r[0].Items[0].Failed[0] != "sdb1" {
		t.Fatalf("%+v", r)
	}
	var is []inc
	waitFor(t, 5*time.Second, "storage incident", func() bool { is = storageInc(); return len(is) == 1 })
	if !strings.Contains(is[0].Title, "RAID array md0 on nas is degraded") || is[0].ResolvedAt != nil {
		t.Fatalf("%+v", is[0])
	}
	refresh() // still degraded: no second alert
	if n := len(storageInc()); n != 1 {
		t.Fatalf("%d incidents", n)
	}
	os.WriteFile(md, []byte(healthy), 0o644)
	refresh()
	waitFor(t, 5*time.Second, "resolved", func() bool { is = storageInc(); return len(is) == 1 && is[0].ResolvedAt != nil })
}
