package collect

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"osintmap/internal/evidence"
)

func newCrtHTTP(t *testing.T, cache *Cache) *HTTP {
	h := NewHTTP(2*time.Second, "t", 0, cache, evidence.NewLog())
	h.Backoff = time.Millisecond
	return h
}

// BUG-003: an HTML error page with 200 must not be cached; the retry must succeed.
func TestCrtValidateBeforeCache(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Write([]byte("<html>Sorry, overloaded</html>"))
			return
		}
		w.Write([]byte(`[{"name_value":"a.example.com","common_name":"a.example.com"}]`))
	}))
	defer srv.Close()
	c := NewCache(t.TempDir(), time.Hour)
	h := newCrtHTTP(t, c)
	got, _, err := CrtSh{Base: srv.URL}.Fetch(context.Background(), h, "example.com")
	if err != nil || len(got) != 1 {
		t.Fatalf("want 1 name after retry, got %v err %v", got, err)
	}
	// second run must come from cache with the GOOD body
	got, _, err = CrtSh{Base: srv.URL}.Fetch(context.Background(), h, "example.com")
	if err != nil || len(got) != 1 || atomic.LoadInt32(&n) != 2 {
		t.Fatalf("cache poisoned or refetched: n=%d err=%v", n, err)
	}
}

// Persistent garbage is never cached and yields an error, not "0 subdomains".
func TestCrtGarbageNeverCached(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>x</html>")) }))
	defer srv.Close()
	c := NewCache(t.TempDir(), time.Hour)
	h := newCrtHTTP(t, c)
	h.Retries = 1
	if _, _, err := (CrtSh{Base: srv.URL}).Fetch(context.Background(), h, "example.com"); err == nil {
		t.Fatal("expected error")
	}
	if _, ok := c.Get(srv.URL + "/?q=%25.example.com&output=json"); ok {
		t.Fatal("garbage was cached")
	}
}

// Truncated JSON (connection cut mid-array) is rejected, not partially parsed.
func TestCrtTruncatedRejected(t *testing.T) {
	if err := validateJSONArray([]byte(`[{"name_value":"a.example.com"},{"name_va`)); err == nil {
		t.Fatal("truncated JSON accepted")
	}
	if err := validateJSONArray([]byte(`[]`)); err != nil {
		t.Fatal(err)
	}
}

// Oversized responses surface a typed error instead of silent truncation.
func TestTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("[" + strings.Repeat("1,", 5000) + "1]"))
	}))
	defer srv.Close()
	h := newCrtHTTP(t, nil)
	_, _, err := h.GetOpts(context.Background(), "x", srv.URL, Opts{MaxBody: 1000})
	var tl *TooLargeError
	if !errors.As(err, &tl) {
		t.Fatalf("want TooLargeError, got %v", err)
	}
}

func TestOtherSourcesRejectHTMLAndDoNotCache(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Write([]byte("<html>maintenance</html>"))
	}))
	defer srv.Close()
	c := NewCache(t.TempDir(), time.Hour)
	h := newCrtHTTP(t, c)
	h.Retries = 0
	for _, s := range []Source{CertSpotter{Base: srv.URL}, OTX{Base: srv.URL}, HackerTarget{Base: srv.URL}} {
		before := atomic.LoadInt32(&hits)
		for i := 0; i < 2; i++ {
			if _, _, err := s.Fetch(context.Background(), h, "example.com"); err == nil {
				t.Fatalf("%s accepted HTML", s.Name())
			}
		}
		if atomic.LoadInt32(&hits)-before != 2 {
			t.Fatalf("%s: bad body was served from cache", s.Name())
		}
	}
}

func TestRetryAfterHonoured(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(429)
	}))
	defer srv.Close()
	h := newCrtHTTP(t, nil)
	if _, _, err := h.Get(context.Background(), "x", srv.URL); err == nil || atomic.LoadInt32(&n) != 1 {
		t.Fatalf("a Retry-After beyond the cap must stop after one request, made %d", n)
	}
	if d := parseRetryAfter("2"); d != 2*time.Second {
		t.Fatal(d)
	}
}
