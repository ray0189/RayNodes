package server

import (
	"sync"
	"time"
)

type ttlEntry struct {
	v   any
	exp time.Time
}

// ttlCache is a tiny bounded cache for unauthenticated read endpoints.
type ttlCache struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]ttlEntry
}

func newTTLCache(ttl time.Duration) *ttlCache { return &ttlCache{ttl: ttl, m: map[string]ttlEntry{}} }

func (c *ttlCache) get(k string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || time.Now().After(e.exp) {
		return nil, false
	}
	return e.v, true
}

func (c *ttlCache) put(k string, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) > 100 {
		c.m = map[string]ttlEntry{}
	}
	c.m[k] = ttlEntry{v, time.Now().Add(c.ttl)}
}

func (c *ttlCache) clear() {
	c.mu.Lock()
	c.m = map[string]ttlEntry{}
	c.mu.Unlock()
}
