package collect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"osintmap/internal/evidence"
)

func TestValidateRequestURL(t *testing.T) {
	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	bad := []string{
		"file:///etc/passwd",
		"ftp://example.com/x",
		"javascript:alert(1)",
		"https://127.0.0.1/x",
		"http://169.254.169.254/latest/meta-data/",
		"https://[::1]/x",
		"https:///missing-host",
	}
	for _, s := range bad {
		if err := validateRequestURL(parse(s), true); err == nil {
			t.Errorf("%s must be refused", s)
		}
	}
	for _, s := range []string{"https://rdap.org/domain/example.com", "http://example.com/x"} {
		if err := validateRequestURL(parse(s), true); err != nil {
			t.Errorf("%s must be accepted: %v", s, err)
		}
	}
	// With the guard off (direct NewHTTP use), only the scheme allow-list applies.
	if err := validateRequestURL(parse("file:///etc/passwd"), false); err == nil {
		t.Error("unsupported scheme must be refused even without the private guard")
	}
}

// A hostname that resolves to loopback must be caught at dial time, not just
// when the URL contains a literal IP (DNS rebinding / localhost alias).
func TestDialTimePrivateGuard(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Hostname()
	if host != "127.0.0.1" {
		t.Skipf("test server host is %q, not 127.0.0.1", host)
	}

	h := NewHTTP(2*time.Second, "test", 0, nil, evidence.NewLog())
	h.RestrictPrivate = true
	// "localhost" is a hostname, so the literal-IP URL check passes; the dial
	// hook sees the resolved address and must refuse it.
	_, _, err = h.Get(context.Background(), "test", "http://localhost:"+u.Port()+"/")
	if err == nil || !strings.Contains(err.Error(), "non-public destination") {
		t.Fatalf("expected dial-time refusal, got %v", err)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("request reached the loopback server (%d hits)", n)
	}
}

func TestInitialPrivateLiteralRefused(t *testing.T) {
	old := allowPrivateRedirects
	allowPrivateRedirects = false
	defer func() { allowPrivateRedirects = old }()

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()

	h := NewHTTP(2*time.Second, "test", 0, nil, evidence.NewLog())
	h.RestrictPrivate = true
	if _, _, err := h.Get(context.Background(), "test", srv.URL+"/"); err == nil || !strings.Contains(err.Error(), "non-public destination") {
		t.Fatalf("expected initial-URL refusal, got %v", err)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("request reached the loopback server (%d hits)", n)
	}
}
