package ops

// svc.detail and svc.history: read-only systemd views. svc.detail asks
// systemctl for a fixed list of properties only; it never reads
// Environment= or other properties that can hold secrets.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

func init() {
	rpcs["svc.detail"] = svcDetail
	rpcs["svc.history"] = svcHistory
}

var svcProps = []string{"Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath",
	"NRestarts", "Restart", "RestartUSec", "Result", "ExecMainStatus", "ExecMainCode", "ExecMainStartTimestamp", "ExecMainExitTimestamp",
	"ActiveEnterTimestamp", "InactiveEnterTimestamp", "MainPID", "MemoryCurrent", "MemoryMax", "CPUUsageNSec", "TasksCurrent",
	"Requires", "Wants", "BindsTo", "After", "Before", "WantedBy", "RequiredBy", "TriggeredBy", "Triggers", "User", "StartLimitBurst", "StartLimitIntervalUSec"}

func svcDetail(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a struct{ Unit string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if !unitRE.MatchString(a.Unit) {
		return nil, errors.New("invalid unit name")
	}
	out, code, err := runCmd(ctx, "systemctl", "show", "--no-pager", "-p", strings.Join(svcProps, ","), "--", a.Unit)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, errors.New("systemctl show failed")
	}
	return parseSystemctlShow(out), nil
}

func parseSystemctlShow(out string) map[string]any {
	allowed := map[string]bool{}
	for _, p := range svcProps {
		allowed[p] = true
	}
	res := map[string]any{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok || !allowed[k] {
			continue
		}
		switch k {
		case "Requires", "Wants", "BindsTo", "After", "Before", "WantedBy", "RequiredBy", "TriggeredBy", "Triggers":
			f := strings.Fields(v)
			if len(f) > 200 {
				f = f[:200]
			}
			res[k] = f
		case "NRestarts", "ExecMainStatus", "MainPID", "TasksCurrent", "StartLimitBurst":
			n, err := strconv.ParseInt(v, 10, 64)
			if err == nil {
				res[k] = n
			}
		case "MemoryCurrent", "MemoryMax", "CPUUsageNSec":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil && n != ^uint64(0) {
				res[k] = n
			}
		default:
			if len(v) > 500 {
				v = v[:500]
			}
			res[k] = v
		}
	}
	return res
}

type SvcEvent struct {
	Unit    string    `json:"unit"`
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"` // failed | restart
	Message string    `json:"message"`
}

// Message IDs from systemd's catalog.
const (
	msgUnitFailed  = "be02cf6855d2428ba40df7e9d022f03d"
	msgUnitRestart = "5eb03494b6584870a536b337290809b3"
)

// svc.history lists unit failures and automatic restarts from the last
// 7 days (newest first, at most 1000).
func svcHistory(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a struct{ Unit string }
	decodeArgs(raw, &a)
	args := []string{"--no-pager", "-o", "json", "-r", "-n", "1000", "--since", "-7d", "MESSAGE_ID=" + msgUnitFailed, "MESSAGE_ID=" + msgUnitRestart}
	if a.Unit != "" {
		if !unitRE.MatchString(a.Unit) {
			return nil, errors.New("invalid unit name")
		}
		args = append(args, "UNIT="+a.Unit)
	}
	out, _, err := runCmd(ctx, "journalctl", args...)
	if err != nil {
		return nil, err
	}
	return parseSvcHistory(out), nil
}

func parseSvcHistory(out string) []SvcEvent {
	evs := []SvcEvent{}
	for _, l := range strings.Split(out, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) != nil {
			continue
		}
		str := func(k string) string { s, _ := m[k].(string); return s }
		unit := str("UNIT")
		if unit == "" {
			unit = str("USER_UNIT")
		}
		us, _ := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64)
		kind := "failed"
		if str("MESSAGE_ID") == msgUnitRestart {
			kind = "restart"
		}
		msg := str("MESSAGE")
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if unit == "" || us == 0 {
			continue
		}
		evs = append(evs, SvcEvent{Unit: unit, At: time.UnixMicro(us).UTC(), Kind: kind, Message: msg})
	}
	return evs
}
