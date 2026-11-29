// Package ratelimit implements bounded fixed-window limits and named locks
// for local scan, case and investigation operations. All state is in memory;
// it resets on restart, which is appropriate for a loopback single-user tool.
package ratelimit

import (
	"sync"
	"time"
)

// Limit is a maximum number of requests in a rolling-from-start window.
type Limit struct {
	Requests int
	Window   time.Duration
}

// DefaultLimits matches the documented API contract: generous reads, tighter
// writes and a strict cap on scan/collection runs.
func DefaultLimits() (global, user, scan Limit) {
	return Limit{Requests: 120, Window: time.Minute},
		Limit{Requests: 120, Window: time.Minute},
		Limit{Requests: 5, Window: time.Minute}
}

type bucket struct {
	start time.Time
	count int
}

// Limiter tracks global, per-user and per-target buckets.
type Limiter struct {
	mu     sync.Mutex
	global Limit
	user   Limit
	scan   Limit
	g      bucket
	users  map[string]*bucket
	scans  map[string]*bucket
	now    func() time.Time
}

func New(global, user, scan Limit) *Limiter {
	return &Limiter{
		global: global, user: user, scan: scan,
		users: map[string]*bucket{}, scans: map[string]*bucket{},
		now: time.Now,
	}
}

// SetClock is used by tests to make windows deterministic.
func (l *Limiter) SetClock(fn func() time.Time) {
	if fn != nil {
		l.now = fn
	}
}

func advance(b *bucket, lim Limit, now time.Time) {
	if lim.Window <= 0 || now.Sub(b.start) >= lim.Window {
		b.start = now
		b.count = 0
	}
}

func allow(b *bucket, lim Limit, now time.Time) (bool, time.Duration) {
	if lim.Requests <= 0 {
		return false, lim.Window
	}
	advance(b, lim, now)
	if b.count >= lim.Requests {
		retry := lim.Window - now.Sub(b.start)
		if retry < 0 {
			retry = 0
		}
		return false, retry
	}
	b.count++
	return true, 0
}

// AllowGlobal applies to every request, including reads.
func (l *Limiter) AllowGlobal() (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return allow(&l.g, l.global, l.now())
}

// AllowUser applies to the single local identity; it is the hook for future
// per-session limits without changing call sites.
func (l *Limiter) AllowUser(id string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.users[id]
	if b == nil {
		b = &bucket{}
		l.users[id] = b
	}
	return allow(b, l.user, l.now())
}

// AllowScan limits expensive collection/email runs per target.
func (l *Limiter) AllowScan(target string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.scans[target]
	if b == nil {
		b = &bucket{}
		l.scans[target] = b
	}
	return allow(b, l.scan, l.now())
}
