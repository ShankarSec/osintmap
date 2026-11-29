package ratelimit

import (
	"sync"
	"time"
)

// Locker provides named, expiring locks. Keys are explicit scopes such as
// "scan:example.com", "case:C-0001" or "investigation:20261126T120000Z".
type Locker struct {
	mu   sync.Mutex
	held map[string]time.Time
	now  func() time.Time
}

func NewLocker() *Locker {
	return &Locker{held: map[string]time.Time{}, now: time.Now}
}

// SetClock is used by tests for deterministic expiry.
func (l *Locker) SetClock(fn func() time.Time) {
	if fn != nil {
		l.now = fn
	}
}

// TryLock acquires key for ttl. The returned release function is idempotent.
// A second caller receives ok=false while the lock is held.
func (l *Locker) TryLock(key string, ttl time.Duration) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.purge(now)
	if _, busy := l.held[key]; busy {
		return func() {}, false
	}
	l.held[key] = now.Add(ttl)
	var once sync.Once
	return func() {
		once.Do(func() { l.Unlock(key) })
	}, true
}

// Unlock releases key explicitly.
func (l *Locker) Unlock(key string) {
	l.mu.Lock()
	delete(l.held, key)
	l.mu.Unlock()
}

// Locked reports whether key is currently held.
func (l *Locker) Locked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purge(l.now())
	_, ok := l.held[key]
	return ok
}

func (l *Locker) purge(now time.Time) {
	for k, expiry := range l.held {
		if !now.Before(expiry) {
			delete(l.held, k)
		}
	}
}
