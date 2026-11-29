package ratelimit

import (
	"testing"
	"time"
)

func TestGlobalAndUserLimits(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	l := New(Limit{Requests: 2, Window: time.Minute}, Limit{Requests: 1, Window: time.Minute}, Limit{Requests: 1, Window: time.Minute})
	l.SetClock(func() time.Time { return now })

	for i := 0; i < 2; i++ {
		if ok, _ := l.AllowGlobal(); !ok {
			t.Fatalf("global request %d denied", i)
		}
	}
	if ok, retry := l.AllowGlobal(); ok || retry <= 0 {
		t.Fatalf("third global request allowed, retry=%v", retry)
	}
	now = now.Add(time.Minute)
	if ok, _ := l.AllowGlobal(); !ok {
		t.Fatal("window did not reset")
	}

	if ok, _ := l.AllowUser("alice"); !ok {
		t.Fatal("first user request denied")
	}
	if ok, _ := l.AllowUser("alice"); ok {
		t.Fatal("second user request allowed")
	}
	if ok, _ := l.AllowUser("bob"); !ok {
		t.Fatal("user buckets are not independent")
	}
}

func TestScanLimitPerTarget(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	l := New(Limit{Requests: 100, Window: time.Minute}, Limit{Requests: 100, Window: time.Minute}, Limit{Requests: 2, Window: time.Minute})
	l.SetClock(func() time.Time { return now })
	for i := 0; i < 2; i++ {
		if ok, _ := l.AllowScan("example.com"); !ok {
			t.Fatalf("scan %d denied", i)
		}
	}
	if ok, retry := l.AllowScan("example.com"); ok || retry <= 0 {
		t.Fatalf("scan cap not applied: %v", retry)
	}
	if ok, _ := l.AllowScan("other.test"); !ok {
		t.Fatal("per-target buckets are not independent")
	}
}

func TestLockerConflictReleaseAndExpiry(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	l := NewLocker()
	l.SetClock(func() time.Time { return now })
	release, ok := l.TryLock("scan:example.com", 10*time.Second)
	if !ok {
		t.Fatal("first lock failed")
	}
	if _, ok := l.TryLock("scan:example.com", 10*time.Second); ok {
		t.Fatal("second lock succeeded while held")
	}
	if !l.Locked("scan:example.com") {
		t.Fatal("Locked=false while held")
	}
	release()
	release() // idempotent
	if l.Locked("scan:example.com") {
		t.Fatal("lock not released")
	}
	_, ok = l.TryLock("case:C-1", 5*time.Second)
	if !ok {
		t.Fatal("case lock failed")
	}
	now = now.Add(6 * time.Second)
	if l.Locked("case:C-1") {
		t.Fatal("expired lock still held")
	}
	if _, ok := l.TryLock("case:C-1", 5*time.Second); !ok {
		t.Fatal("expired lock could not be reacquired")
	}
}
