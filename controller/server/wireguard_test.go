package server

import (
	"testing"
	"time"

	"github.com/raynodes/raynodes/agent/ops"
)

func TestWGLinks(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n := []wgNode{
		{NodeID: "a", Interfaces: []ops.WGInterface{{Name: "wg0", PublicKey: "KA", Peers: []ops.WGPeer{{PublicKey: "KB", LastHandshake: now.Unix() - 30}, {PublicKey: "KC", LastHandshake: now.Unix() - 600}, {PublicKey: "EXT"}}}}},
		{NodeID: "b", Interfaces: []ops.WGInterface{{Name: "wg0", PublicKey: "KB", Peers: []ops.WGPeer{{PublicKey: "KA"}}}}},
		{NodeID: "c", Interfaces: []ops.WGInterface{{Name: "wg1", PublicKey: "KC"}}},
	}
	got := map[string]string{}
	for _, l := range wgLinks(n, now) {
		got[l.From+">"+l.To] = l.State
	}
	if len(got) != 3 || got["a>b"] != "up" || got["a>c"] != "stale" || got["b>a"] != "never" {
		t.Fatalf("%v", got)
	}
}
