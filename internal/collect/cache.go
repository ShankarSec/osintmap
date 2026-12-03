package collect

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"osintmap/internal/fsutil"
	"path/filepath"
	"time"
)

// Cache is a small on-disk cache for HTTP responses so repeated scans do not
// hammer free APIs (crt.sh in particular).
const MaxCacheEntrySize = 64 << 20 // 64 MB

type Cache struct {
	dir string
	ttl time.Duration
}

type cacheEntry struct {
	URL     string    `json:"url"`
	Status  int       `json:"status"`
	Fetched time.Time `json:"fetched"`
	Body    []byte    `json:"body"`
}

func NewCache(dir string, ttl time.Duration) *Cache { return &Cache{dir: dir, ttl: ttl} }

func (c *Cache) path(url string) string {
	h := sha256.Sum256([]byte(url))
	return filepath.Join(c.dir, hex.EncodeToString(h[:])+".json.gz")
}

func (c *Cache) Get(url string) (*cacheEntry, bool) {
	if c == nil || c.ttl <= 0 {
		return nil, false
	}
	f, err := os.Open(c.path(url))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, MaxCacheEntrySize+1))
	if err != nil {
		return nil, false
	}
	if int64(len(raw)) > MaxCacheEntrySize {
		_ = os.Remove(c.path(url))
		return nil, false
	}
	var e cacheEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, false
	}
	if e.URL != url || time.Since(e.Fetched) > c.ttl {
		return nil, false
	}
	return &e, true
}

func (c *Cache) Put(url string, status int, body []byte) {
	if c == nil || c.ttl <= 0 {
		return
	}
	// Reject oversized decoded responses before encoding or writing them.
	// Also remove a stale entry for this URL so a new call cannot observe an
	// old cached value after an oversized write is attempted.
	if int64(len(body)) > MaxCacheEntrySize {
		_ = os.Remove(c.path(url))
		return
	}
	if err := os.MkdirAll(c.dir, fsutil.DirMode); err != nil {
		return
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(cacheEntry{URL: url, Status: status, Fetched: time.Now().UTC(), Body: body}); err != nil {
		return
	}
	if err := zw.Close(); err != nil { // a failed Close leaves a truncated gzip stream
		return
	}
	// unique temp name: concurrent workers fetching the same URL must not share one
	f, err := os.CreateTemp(c.dir, "put-*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	_, werr := io.Copy(f, &buf)
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Rename(tmp, c.path(url)) != nil {
		_ = os.Remove(tmp)
	}
}
