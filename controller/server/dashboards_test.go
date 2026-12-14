package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/raynodes/raynodes/controller/store"
)

func TestDashboardsOwnershipAndValidation(t *testing.T) {
	s := newTestServer(t)
	s.Store.CreateNode(&store.Node{ID: "n1", Hostname: "web", PublicKey: []byte("k"), CreatedAt: time.Now()})
	ann := &reqCtx{user: &store.User{Username: "ann", Role: "viewer"}}
	bob := &reqCtx{user: &store.User{Username: "bob", Role: "viewer"}}
	call := func(rc *reqCtx, body string) (int, string) {
		w := httptest.NewRecorder()
		s.handleDashboardSave(w, httptest.NewRequest("POST", "/api/dashboards", strings.NewReader(body)), rc)
		return w.Code, w.Body.String()
	}
	list := func(rc *reqCtx) []store.Dashboard {
		w := httptest.NewRecorder()
		s.handleDashboards(w, httptest.NewRequest("GET", "/api/dashboards", nil), rc)
		var out []store.Dashboard
		json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	mk := func(spec string) string {
		b, _ := json.Marshal(map[string]any{"name": "Ops", "spec": spec})
		return string(b)
	}
	for spec, want := range map[string]string{
		`{"range":5,"panels":[]}`:                                          "range must be",
		`{"panels":[{"title":"x","node":"nope","keys":["cpu"]}]}`:          "unknown device",
		`{"panels":[{"title":"x","node":"n1","keys":["cpu;drop"]}]}`:       "invalid series",
		`{"panels":[{"title":"x","node":"n1","keys":["cpu"],"unit":"$"}]}`: "invalid unit",
		`{"panels":[],"evil":1}`:                                           "invalid dashboard",
	} {
		if c, b := call(ann, mk(spec)); c != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", spec, c, b)
		}
	}
	c, b := call(ann, mk(`{"panels":[{"title":"CPU","node":"n1","keys":["cpu","fs.*.pct"]}]}`))
	if c != 200 {
		t.Fatalf("save: %d %s", c, b)
	}
	var d store.Dashboard
	json.Unmarshal([]byte(b), &d)
	if d.Owner != "ann" || !strings.Contains(d.Spec, `"unit":"num"`) || !strings.Contains(d.Spec, `"range":86400`) {
		t.Fatalf("stored %+v", d)
	}
	if len(list(bob)) != 0 || len(list(ann)) != 1 {
		t.Fatal("private dashboard visible to another user")
	}
	// Another viewer cannot edit, delete, or take ownership.
	if c, _ := call(bob, `{"id":`+itoa(int(d.ID))+`,"delete":true}`); c != 404 {
		t.Fatalf("bob deleted: %d", c)
	}
	if c, _ := call(bob, `{"id":`+itoa(int(d.ID))+`,"name":"mine","spec":"{}"}`); c != 404 {
		t.Fatalf("bob edited: %d", c)
	}
	c, b = call(ann, `{"id":`+itoa(int(d.ID))+`,"name":"Ops","shared":true,"owner":"bob","spec":"{}"}`)
	json.Unmarshal([]byte(b), &d)
	if c != 200 || d.Owner != "ann" || len(list(bob)) != 1 {
		t.Fatalf("share: %d %+v", c, d)
	}
}
