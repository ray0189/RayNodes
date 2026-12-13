package auth

import (
	"sync"
	"time"
)

// Limiter counts events per key in a sliding window and locks the key out
// once the limit is reached.
type Limiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	lockout time.Duration
	now     func() time.Time
	m       map[string]*bucket
}

type bucket struct {
	hits        []time.Time
	lockedUntil time.Time
}

func NewLimiter(limit int, window, lockout time.Duration, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{limit: limit, window: window, lockout: lockout, now: now, m: map[string]*bucket{}}
}

// Blocked reports whether key is currently locked out.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	return b != nil && l.now().Before(b.lockedUntil)
}

// Hit records an event; it returns false if key is (now) locked out.
func (l *Limiter) Hit(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.m) > 100000 { // bound memory under attack
		for k, b := range l.m {
			if now.After(b.lockedUntil) && (len(b.hits) == 0 || now.Sub(b.hits[len(b.hits)-1]) > l.window) {
				delete(l.m, k)
			}
		}
	}
	b := l.m[key]
	if b == nil {
		b = &bucket{}
		l.m[key] = b
	}
	if now.Before(b.lockedUntil) {
		return false
	}
	kept := b.hits[:0]
	for _, t := range b.hits {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	b.hits = append(kept, now)
	if len(b.hits) > l.limit {
		b.lockedUntil = now.Add(l.lockout)
		b.hits = nil
		return false
	}
	return true
}

func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}
