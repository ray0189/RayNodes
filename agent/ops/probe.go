package ops

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/raynodes/raynodes/probe"
)

func init() {
	rpcs["net.probe"] = netProbe
	rpcs["net.trace"] = netTrace
}

// netProbe runs one synthetic check from this node. Destinations are
// restricted to the node's own probe_allow ranges; the check is applied to
// every resolved address actually dialled.
func netProbe(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var s probe.Spec
	if err := decodeArgs(raw, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	g, err := probe.AllowList(e.Policy.ProbeAllow)
	if err != nil {
		return nil, err
	}
	return probe.Run(ctx, s, g), nil
}

type Hop struct {
	TTL  int      `json:"ttl"`
	Addr string   `json:"addr,omitempty"` // empty: no reply
	Ms   *float64 `json:"ms,omitempty"`
}

// netTrace discovers the network path to an allowed host (unprivileged).
func netTrace(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		Target string `json:"target"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if !regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$|^[0-9a-fA-F:]{2,39}$`).MatchString(a.Target) || strings.HasPrefix(a.Target, "-") {
		return nil, errors.New("target must be a host name or IP address")
	}
	g, err := probe.AllowList(e.Policy.ProbeAllow)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(a.Target)
	if ip == nil {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", a.Target)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("cannot resolve target")
		}
		ip = ips[0]
	}
	if err := g(ip); err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	res, err := tracePath(cctx, ip, 30, time.Second)
	if err != nil {
		return nil, err
	}
	return map[string]any{"target": ip.String(), "hops": res}, nil
}
