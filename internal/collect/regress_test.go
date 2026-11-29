package collect

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"osintmap/internal/evidence"
)

// BUG-086: a Cert Spotter page that fails after page 1 must be reported as partial.
func TestCertSpotterLaterPageFailureIsPartial(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			fmt.Fprint(w, `[{"id":"1","dns_names":["a.example.com"],"not_before":"2024-01-01T00:00:00Z","not_after":"2025-01-01T00:00:00Z","issuer":{"name":"X"}}]`)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	found, _, err := CertSpotter{Base: srv.URL}.Fetch(context.Background(), newTestHTTP(t), "example.com")
	var pe *PartialError
	if !asPartial(err, &pe) {
		t.Fatalf("want PartialError, got %v", err)
	}
	if len(found) != 1 || found[0].Name != "a.example.com" {
		t.Fatalf("earlier pages must be kept: %+v", found)
	}
}

// BUG-086: hitting the page cap is partial too.
func TestCertSpotterPageCapIsPartial(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := atomic.AddInt32(&n, 1)
		fmt.Fprintf(w, `[{"id":"%d","dns_names":["h%d.example.com"],"issuer":{"name":"X"}}]`, i, i)
	}))
	defer srv.Close()
	found, _, err := CertSpotter{Base: srv.URL}.Fetch(context.Background(), newTestHTTP(t), "example.com")
	var pe *PartialError
	if !asPartial(err, &pe) || len(found) != maxCertSpotterPages {
		t.Fatalf("err=%v found=%d", err, len(found))
	}
	if want := fmt.Sprintf("%d hosts discovered", maxCertSpotterPages); !strings.Contains(pe.Reason, want) {
		t.Fatalf("reason should state the host count (%q): %s", want, pe.Reason)
	}
}

// A listing that ends cleanly is NOT partial.
func TestCertSpotterCompleteIsNotPartial(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			fmt.Fprint(w, `[{"id":"1","dns_names":["a.example.com"],"issuer":{"name":"X"}}]`)
			return
		}
		fmt.Fprint(w, `[]`)
	}))
	defer srv.Close()
	_, _, err := CertSpotter{Base: srv.URL}.Fetch(context.Background(), newTestHTTP(t), "example.com")
	if err != nil {
		t.Fatal(err)
	}
}

func asPartial(err error, pe **PartialError) bool {
	p, ok := err.(*PartialError)
	*pe = p
	return ok
}

// BUG-044: a refused connection is not retried.
func TestConnectionRefusedNotRetried(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens any more
	log := evidence.NewLog()
	h := NewHTTP(2*time.Second, "t", 0, nil, log)
	h.Backoff = time.Millisecond
	_, _, err := h.Get(context.Background(), "t", "http://"+addr+"/")
	if err == nil {
		t.Fatal("expected error")
	}
	if got := len(log.Items()); got != 1 {
		t.Fatalf("expected exactly 1 attempt, evidence has %d", got)
	}
}

// Redirect policy: no downgrade to http, no hop to a private literal.
func TestRedirectPolicy(t *testing.T) {
	allowPrivateRedirects = false
	defer func() { allowPrivateRedirects = true }()
	mk := func(u string) *http.Request { r, _ := http.NewRequest("GET", u, nil); return r }
	if err := checkRedirect(mk("http://169.254.169.254/"), []*http.Request{mk("https://rdap.org/x")}); err == nil {
		t.Error("link-local redirect must be refused")
	}
	if err := checkRedirect(mk("http://rdap.example/"), []*http.Request{mk("https://rdap.org/x")}); err == nil {
		t.Error("https->http downgrade must be refused")
	}
	if err := checkRedirect(mk("https://rdap.verisign.com/x"), []*http.Request{mk("https://rdap.org/x")}); err != nil {
		t.Errorf("normal referral must work: %v", err)
	}
	via := make([]*http.Request, maxRedirects)
	for i := range via {
		via[i] = mk("https://a.example/")
	}
	if err := checkRedirect(mk("https://a.example/"), via); err == nil {
		t.Error("long chain must stop")
	}
}

func TestIsPublicIP(t *testing.T) {
	no := []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.5.5", "169.254.169.254", "0.0.0.0", "100.64.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1", "2001:db8::1", "3fff::1"}
	for _, s := range no {
		if IsPublicIP(net.ParseIP(s)) {
			t.Errorf("%s must not be public", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !IsPublicIP(net.ParseIP(s)) {
			t.Errorf("%s must be public", s)
		}
	}
}

// BUG-087: --probe must not connect to loopback/private destinations.
func TestProbeRefusesPrivateDestination(t *testing.T) {
	probeAllowPrivate = false
	defer func() { probeAllowPrivate = true }()
	var hit int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hit, 1) }))
	defer srv.Close()
	_, _, err := probeURL(context.Background(), srv.URL+"/", "127.0.0.1", 2*time.Second, "t", evidence.NewLog())
	if err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("expected refusal, got %v", err)
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatal("request reached the private server")
	}
}

// BUG-090: MX provider hints need a real domain-suffix match.
func TestMXHintsNeedSuffixMatch(t *testing.T) {
	for _, mx := range []string{"10 evilgoogle.com", "10 google.com.attacker.net", "10 notmimecast.com"} {
		if got := ServicesFrom(nil, []string{mx}); len(got) != 0 {
			t.Errorf("%q wrongly matched %v", mx, got)
		}
	}
	if got := ServicesFrom(nil, []string{"1 aspmx.l.google.com"}); len(got) != 1 {
		t.Errorf("real Google MX not matched: %v", got)
	}
	if got := ServicesFrom(nil, []string{"10 eu-smtp-inbound-1.mimecast.com."}); len(got) != 1 {
		t.Errorf("real Mimecast MX not matched: %v", got)
	}
}

// BUG-088: a DNS failure while probing for a wildcard must be reported as
// "unknown", never silently as "no wildcard".
type failingResolver struct{ fakeResolver }

func (f *failingResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	return nil, &net.DNSError{Err: "server misbehaving", Name: h, IsTemporary: true}
}

func TestWildcardFailureIsUnknown(t *testing.T) {
	d := &DNS{R: &failingResolver{}, Timeout: time.Second, Log: evidence.NewLog()}
	ips, _, failed := d.Wildcard(context.Background(), "example.com")
	if len(ips) != 0 || !failed {
		t.Fatalf("ips=%v failed=%v", ips, failed)
	}
}

// BUG-077: the evidence log must say "invalid" for a rejected 200 response.
func TestRejectedBodyIsInvalidEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>busy</html>") }))
	defer srv.Close()
	log := evidence.NewLog()
	h := NewHTTP(2*time.Second, "t", 0, nil, log)
	h.Backoff, h.Retries = time.Millisecond, 1
	if _, _, err := h.GetOpts(context.Background(), "crtsh", srv.URL, Opts{Validate: validateJSONArray}); err == nil {
		t.Fatal("expected rejection")
	}
	for _, e := range log.Items() {
		if e.Status == "200" {
			t.Fatalf("rejected body logged as plain 200: %+v", e)
		}
		if e.Status != "invalid" || !strings.Contains(e.Note, "rejected") {
			t.Fatalf("unexpected evidence: %+v", e)
		}
	}
}
