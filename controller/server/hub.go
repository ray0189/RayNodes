package server

import (
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/raynodes/raynodes/protocol"
)

// agentConn is one authenticated, encrypted node session.
type agentConn struct {
	nodeID string
	sess   *yamux.Session
	since  time.Time
	cipher string

	mu        sync.Mutex
	hello     *protocol.Hello
	metrics   *protocol.Metrics
	rtt       time.Duration
	lastStore time.Time
	docker    *dockerSummary
	updates   *updateSummary
	updatesAt time.Time
}

type dockerSummary struct {
	Running   int `json:"running"`
	Total     int `json:"total"`
	Unhealthy int `json:"unhealthy"`
}

type updateSummary struct {
	Total    int `json:"total"`
	Security int `json:"security"`
}

type hub struct {
	mu sync.Mutex
	m  map[string]*agentConn
}

func newHub() *hub { return &hub{m: map[string]*agentConn{}} }

func (h *hub) register(ac *agentConn) {
	h.mu.Lock()
	old := h.m[ac.nodeID]
	h.m[ac.nodeID] = ac
	h.mu.Unlock()
	if old != nil {
		old.sess.Close()
	}
}

func (h *hub) unregister(ac *agentConn) {
	h.mu.Lock()
	if h.m[ac.nodeID] == ac {
		delete(h.m, ac.nodeID)
	}
	h.mu.Unlock()
}

func (h *hub) get(id string) *agentConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m[id]
}

// disconnect immediately tears down a node's session (revocation).
func (h *hub) disconnect(id string) {
	h.mu.Lock()
	ac := h.m[id]
	delete(h.m, id)
	h.mu.Unlock()
	if ac != nil {
		ac.sess.Close()
	}
}

func (h *hub) closeAll() {
	h.mu.Lock()
	all := h.m
	h.m = map[string]*agentConn{}
	h.mu.Unlock()
	for _, ac := range all {
		ac.sess.Close()
	}
}
