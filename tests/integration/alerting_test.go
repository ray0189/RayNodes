package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

type apiAlert struct {
	ID         int64  `json:"id"`
	NodeID     string `json:"node_id"`
	Suppressed string `json:"suppressed"`
	AckedBy    string `json:"acked_by"`
}

type apiIncident struct {
	Title string
	Data  struct {
		Events   []struct{ Key string }
		Grouping string
		Note     string
	}
}

func TestAlertingMaintenanceAckIncidents(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	actxA, stopA := context.WithCancel(context.Background())
	actxB, stopB := context.WithCancel(context.Background())
	a, _ := e.node(actxA, "app-1", ops.Policy{})
	b, _ := e.node(actxB, "db-1", ops.Policy{})

	// operator with monitor rights on app-1 only
	e.call("POST", "/api/users", map[string]string{"username": "ops", "new_password": "operator-password-1", "role": "operator", "password": adminPW}, nil)
	var users []struct {
		ID       int64
		Username string
	}
	e.call("GET", "/api/users", nil, &users)
	for _, u := range users {
		if u.Username == "ops" {
			e.call("POST", fmt.Sprintf("/api/users/%d", u.ID), map[string]any{"password": adminPW, "grants": []map[string]any{{"node_id": a, "caps": []string{"monitor"}}}}, nil)
		}
	}
	o, code := e.loginAs("ops", "operator-password-1", "")
	if code != 200 {
		t.Fatalf("operator login %d", code)
	}

	now := time.Now().Unix()
	for _, bad := range []map[string]any{
		{"name": "x", "scope": "node:" + b, "starts_at": now - 3600, "ends_at": now + 3600},
		{"name": "x", "scope": "node:" + b, "starts_at": now, "ends_at": now + 8*86400},
		{"name": "x", "scope": "node:nope", "starts_at": now, "ends_at": now + 3600},
		{"name": "x", "scope": "everything", "starts_at": now, "ends_at": now + 3600},
		{"name": "", "scope": "*", "starts_at": now, "ends_at": now + 3600},
	} {
		if c := e.call("POST", "/api/maintenance", bad, nil); c != 400 {
			t.Errorf("accepted bad window %v: %d", bad, c)
		}
	}
	win := map[string]any{"name": "DB upgrade", "scope": "node:" + b, "starts_at": now, "ends_at": now + 3600}
	if c := o.call("POST", "/api/maintenance", win, nil); c != 403 {
		t.Fatalf("operator created maintenance: %d", c)
	}
	if c := e.call("POST", "/api/maintenance", win, nil); c != 200 {
		t.Fatalf("maintenance: %d", c)
	}

	rs := []map[string]any{}
	e.call("GET", "/api/alert-rules", nil, &rs)
	for _, r := range rs {
		e.call("POST", "/api/alert-rules", map[string]any{"id": r["id"], "delete": true}, nil)
	}
	if c := e.call("POST", "/api/alert-rules", map[string]any{"name": "Down", "kind": "offline", "duration_sec": 0, "node_id": "*", "enabled": true, "escalate_sec": 60}, nil); c != 400 {
		t.Fatalf("1-minute escalation accepted: %d", c)
	}
	e.call("POST", "/api/alert-rules", map[string]any{"name": "Down", "kind": "offline", "duration_sec": 0, "node_id": "*", "enabled": true, "escalate_sec": 600}, nil)
	go e.srv.RunAlerts(ctx, 100*time.Millisecond)

	stopB()
	e.waitOnline(b, false)
	time.Sleep(20 * time.Second / 100)
	stopA()
	e.waitOnline(a, false)

	var all []apiAlert
	waitFor(t, 10*time.Second, "two alerts", func() bool { all = nil; e.call("GET", "/api/alerts", nil, &all); return len(all) == 2 })
	byNode := map[string]apiAlert{}
	for _, x := range all {
		byNode[x.NodeID] = x
	}
	if byNode[b].Suppressed != "maintenance: DB upgrade" || byNode[a].Suppressed != "" {
		t.Fatalf("suppression: %+v", all)
	}

	var mine []apiAlert
	o.call("GET", "/api/alerts", nil, &mine)
	if len(mine) != 1 || mine[0].NodeID != a {
		t.Fatalf("operator sees other devices' alerts: %+v", mine)
	}
	if c := o.call("POST", fmt.Sprintf("/api/alerts/%d/ack", byNode[b].ID), nil, nil); c != 404 {
		t.Fatalf("operator acked an alert on a device they cannot see: %d", c)
	}
	var ack struct{ OK bool }
	if c := o.call("POST", fmt.Sprintf("/api/alerts/%d/ack", byNode[a].ID), nil, &ack); c != 200 || !ack.OK {
		t.Fatalf("ack: %d %+v", c, ack)
	}
	o.call("POST", fmt.Sprintf("/api/alerts/%d/ack", byNode[a].ID), nil, &ack)
	if ack.OK {
		t.Fatal("acknowledged twice")
	}
	mine = nil
	o.call("GET", "/api/alerts", nil, &mine)
	if mine[0].AckedBy != "ops" {
		t.Fatalf("ack not recorded: %+v", mine)
	}

	// Both devices went down within 2 minutes: one incident, grouped by timing only.
	var incs []apiIncident
	waitFor(t, 5*time.Second, "incident", func() bool {
		incs = nil
		e.call("GET", "/api/incidents", nil, &incs)
		return len(incs) == 1 && len(incs[0].Data.Events) == 2
	})
	if incs[0].Data.Grouping != "temporal" || incs[0].Data.Note == "" {
		t.Fatalf("incident: %+v", incs[0])
	}
	var oinc []apiIncident
	o.call("GET", "/api/incidents", nil, &oinc)
	if len(oinc) != 0 {
		t.Fatalf("operator sees an incident involving a device they cannot see: %+v", oinc)
	}
	var fc []struct {
		NodeID   string `json:"node_id"`
		Forecast struct{ Status string }
	}
	if c := o.call("GET", "/api/forecasts", nil, &fc); c != 200 {
		t.Fatalf("forecasts: %d", c)
	}
	for _, f := range fc {
		if f.NodeID != a || f.Forecast.Status != "insufficient-data" {
			t.Fatalf("forecast leak or fabricated forecast: %+v", fc)
		}
	}
	var mws []struct{ ID int64 }
	o.call("GET", "/api/maintenance", nil, &mws)
	if len(mws) != 1 {
		t.Fatalf("maintenance list: %+v", mws)
	}
	if c := e.call("POST", "/api/maintenance", map[string]any{"id": mws[0].ID, "end": true}, nil); c != 200 {
		t.Fatalf("end: %d", c)
	}
	waitFor(t, 5*time.Second, "release after maintenance", func() bool {
		all = nil
		e.call("GET", "/api/alerts", nil, &all)
		for _, x := range all {
			if x.NodeID == b && x.Suppressed == "" {
				return true
			}
		}
		return false
	})
}
