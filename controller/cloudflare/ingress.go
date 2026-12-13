package cloudflare

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type Route struct {
	Hostname string `json:"hostname"`
	Service  string `json:"service"`
}

// Rule state of a hostname in an existing ingress config.
type RouteState struct {
	Hostname string `json:"hostname"`
	State    string `json:"state"` // "missing" | "ours" (same service) | "conflict"
	Existing string `json:"existing,omitempty"`
	Shadow   string `json:"shadow,omitempty"` // wildcard rule currently matching the hostname
}

type rule = map[string]json.RawMessage

func parse(cfg json.RawMessage) (map[string]json.RawMessage, []rule, error) {
	top := map[string]json.RawMessage{}
	if len(cfg) > 0 && string(cfg) != "null" {
		if err := json.Unmarshal(cfg, &top); err != nil {
			return nil, nil, fmt.Errorf("tunnel config is not an object: %w", err)
		}
	}
	var rules []rule
	if raw, ok := top["ingress"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &rules); err != nil {
			return nil, nil, fmt.Errorf("tunnel ingress is not a list: %w", err)
		}
	}
	return top, rules, nil
}

func str(r rule, k string) string {
	var s string
	if v, ok := r[k]; ok {
		_ = json.Unmarshal(v, &s)
	}
	return s
}

func wildcardMatches(pattern, host string) bool {
	return strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, pattern[1:]) && host != pattern[2:]
}

// Inspect reports how each route relates to the existing config.
func Inspect(cfg json.RawMessage, routes []Route) ([]RouteState, error) {
	_, rules, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	out := make([]RouteState, 0, len(routes))
	for _, rt := range routes {
		st := RouteState{Hostname: rt.Hostname, State: "missing"}
		for _, r := range rules {
			h := str(r, "hostname")
			if strings.EqualFold(h, rt.Hostname) {
				st.Existing = str(r, "service")
				if st.Existing == rt.Service && str(r, "path") == "" {
					st.State = "ours"
				} else {
					st.State = "conflict"
				}
				break
			}
			if st.Shadow == "" && wildcardMatches(strings.ToLower(h), strings.ToLower(rt.Hostname)) {
				st.Shadow = h
			}
		}
		out = append(out, st)
	}
	return out, nil
}

// AddRoutes returns cfg with rules for the missing routes inserted at the
// top (so wildcard rules cannot shadow them). Every existing rule and every
// other top-level field is preserved. Any conflicting hostname aborts.
func AddRoutes(cfg json.RawMessage, routes []Route) (json.RawMessage, []Route, error) {
	top, rules, err := parse(cfg)
	if err != nil {
		return nil, nil, err
	}
	states, _ := Inspect(cfg, routes)
	var add []rule
	var added []Route
	for i, st := range states {
		switch st.State {
		case "conflict":
			return nil, nil, fmt.Errorf("%s is already routed to %q in this tunnel; RayNodes will not change it", st.Hostname, st.Existing)
		case "missing":
			h, _ := json.Marshal(routes[i].Hostname)
			s, _ := json.Marshal(routes[i].Service)
			add = append(add, rule{"hostname": h, "service": s})
			added = append(added, routes[i])
		}
	}
	if len(add) == 0 {
		return cfg, nil, nil
	}
	if len(rules) == 0 || str(rules[len(rules)-1], "hostname") != "" {
		// Cloudflare requires a final catch-all rule; add one only when absent.
		c, _ := json.Marshal("http_status:404")
		rules = append(rules, rule{"service": c})
	}
	merged := append(add, rules...)
	b, err := json.Marshal(merged)
	if err != nil {
		return nil, nil, err
	}
	top["ingress"] = b
	out, err := json.Marshal(top)
	return out, added, err
}

// RemoveRoutes removes only rules that exactly match one of routes
// (hostname, service, and no other fields). Anything else is kept.
func RemoveRoutes(cfg json.RawMessage, routes []Route) (json.RawMessage, int, error) {
	top, rules, err := parse(cfg)
	if err != nil {
		return nil, 0, err
	}
	if rules == nil {
		return cfg, 0, nil
	}
	kept := rules[:0:0]
	removed := 0
	for _, r := range rules {
		match := false
		if len(r) == 2 {
			for _, rt := range routes {
				if strings.EqualFold(str(r, "hostname"), rt.Hostname) && str(r, "service") == rt.Service {
					match = true
				}
			}
		}
		if match {
			removed++
		} else {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return nil, 0, errors.New("refusing to leave the tunnel with no ingress rules")
	}
	b, _ := json.Marshal(kept)
	top["ingress"] = b
	out, err := json.Marshal(top)
	return out, removed, err
}
