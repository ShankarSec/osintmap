package collect

import (
	"bytes"
	"os"
	"testing"
	"time"
)

func TestCacheRejectsOversizedDecodedEntry(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir, time.Hour)
	url := "https://cache.test/large"
	c.Put(url, 200, bytes.Repeat([]byte("x"), MaxCacheEntrySize+1))
	if _, ok := c.Get(url); ok {
		t.Fatal("oversized cache entry accepted")
	}
	if _, err := os.Stat(c.path(url)); !os.IsNotExist(err) {
		t.Fatalf("oversized entry not removed: %v", err)
	}
}
