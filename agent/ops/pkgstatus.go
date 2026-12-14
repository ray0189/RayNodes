package ops

import (
	"context"
	"encoding/json"
	"os"
	"strings"
)

func init() { rpcs["pkg.status"] = pkgStatus }

// RebootFlag is Debian/Ubuntu's marker that an update needs a reboot.
var RebootFlag = "/var/run/reboot-required"

func pkgStatus(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	res := map[string]any{"reboot_required": false, "packages": []string{}}
	if _, err := os.Stat(RebootFlag); err == nil {
		res["reboot_required"] = true
		if b, err := os.ReadFile(RebootFlag + ".pkgs"); err == nil && len(b) < 64<<10 {
			seen, pk := map[string]bool{}, []string{}
			for _, p := range strings.Fields(string(b)) {
				if !seen[p] && len(pk) < 200 {
					seen[p] = true
					pk = append(pk, p)
				}
			}
			res["packages"] = pk
		}
	}
	return res, nil
}
