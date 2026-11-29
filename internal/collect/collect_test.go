package collect

import (
	"context"
	"crypto/tls"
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

func newTestHTTP(t *testing.T) *HTTP {
	h := NewHTTP(5*time.Second, "test", 0, nil, evidence.NewLog())
	h.Backoff = time.Millisecond
	return h
}

func TestCleanName(t *testing.T) {
	ok := map[string]string{
		"WWW.Example.com.":   "www.example.com",
		"*.example.com":      "example.com",
		"a.b.example.com":    "a.b.example.com",
		"_dmarc.example.com": "_dmarc.example.com",
	}
	for in, want := range ok {
		if got, o := CleanName(in, "example.com"); !o || got != want {
			t.Errorf("CleanName(%q)=%q,%v want %q", in, got, o, want)
		}
	}
	for _, bad := range []string{"evil.com", "notexample.com", "user@example.com", "a b.example.com", "x.example.com.evil.com", ""} {
		if _, o := CleanName(bad, "example.com"); o {
			t.Errorf("CleanName(%q) should be rejected", bad)
		}
	}
}

func TestCrtSh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "%25.example.com") {
			t.Errorf("unexpected query %q", r.URL.RawQuery)
		}
		fmt.Fprint(w, `[
{"issuer_name":"C=US, O=Let's Encrypt, CN=R3","common_name":"www.example.com","name_value":"www.example.com\nexample.com","not_before":"2024-01-01T00:00:00","not_after":"2024-04-01T00:00:00"},
{"issuer_name":"C=US, O=Let's Encrypt, CN=R10","common_name":"www.example.com","name_value":"www.example.com\n*.dev.example.com","not_before":"2025-01-01T00:00:00","not_after":"2025-04-01T00:00:00"},
{"issuer_name":"x","common_name":"evil.com","name_value":"evil.com","not_before":"2025-01-01T00:00:00","not_after":"2025-04-01T00:00:00"}]`)
	}))
	defer srv.Close()
	found, ids, err := CrtSh{Base: srv.URL}.Fetch(context.Background(), newTestHTTP(t), "example.com")
	if err != nil || len(ids) != 1 {
		t.Fatalf("err=%v ids=%v", err, ids)
	}
	got := map[string]Found{}
	for _, f := range found {
		got[f.Name] = f
	}
	if len(got) != 3 {
		t.Fatalf("want 3 names, got %v", got)
	}
	w := got["www.example.com"]
	if w.CertCount != 2 || w.FirstSeen.Year() != 2024 || w.LatestNotAfter.Year() != 2025 || !strings.Contains(w.Issuer, "R10") {
		t.Errorf("aggregation wrong: %+v", w)
	}
	if _, ok := got["dev.example.com"]; !ok {
		t.Error("wildcard cert name should map to dev.example.com")
	}
}

func TestCrtShNonJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>busy</html>") }))
	defer srv.Close()
	if _, _, err := (CrtSh{Base: srv.URL}).Fetch(context.Background(), newTestHTTP(t), "example.com"); err == nil {
		t.Fatal("expected error for HTML response")
	}
}

func TestCertSpotterPaging(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		switch r.URL.Query().Get("after") {
		case "":
			fmt.Fprint(w, `[{"id":"1","dns_names":["a.example.com","example.com"],"not_before":"2025-01-01T00:00:00Z","not_after":"2025-04-01T00:00:00Z","issuer":{"friendly_name":"Let's Encrypt"}}]`)
		case "1":
			fmt.Fprint(w, `[{"id":"2","dns_names":["b.example.com"],"not_before":"2025-02-01T00:00:00Z","not_after":"2025-05-01T00:00:00Z","issuer":{"name":"X"}}]`)
		default:
			fmt.Fprint(w, `[]`)
		}
	}))
	defer srv.Close()
	found, _, err := CertSpotter{Base: srv.URL}.Fetch(context.Background(), newTestHTTP(t), "example.com")
	if err != nil || len(found) != 3 || atomic.LoadInt32(&calls) != 3 {
		t.Fatalf("err=%v found=%d calls=%d", err, len(found), calls)
	}
}

func TestOTXAndHackerTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "passive_dns") {
			fmt.Fprint(w, `{"passive_dns":[{"address":"1.2.3.4","first":"2020-05-01T10:00:00","hostname":"old.example.com","record_type":"A"},{"address":"x","first":"","hostname":"other.org","record_type":"A"}]}`)
			return
		}
		fmt.Fprint(w, "api.example.com,5.6.7.8\nbad.other.org,1.1.1.1\n")
	}))
	defer srv.Close()
	f, _, err := OTX{Base: srv.URL}.Fetch(context.Background(), newTestHTTP(t), "example.com")
	if err != nil || len(f) != 1 || f[0].IPs[0] != "1.2.3.4" || f[0].FirstSeen.Year() != 2020 {
		t.Fatalf("otx: %v %+v", err, f)
	}
	f, _, err = HackerTarget{Base: srv.URL}.Fetch(context.Background(), newTestHTTP(t), "example.com")
	if err != nil || len(f) != 1 || f[0].Name != "api.example.com" {
		t.Fatalf("hackertarget: %v %+v", err, f)
	}
}

func TestHackerTargetLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "API count exceeded - Increase Quota") }))
	defer srv.Close()
	if _, _, err := (HackerTarget{Base: srv.URL}).Fetch(context.Background(), newTestHTTP(t), "example.com"); err == nil {
		t.Fatal("expected quota error")
	}
}

func TestHTTPRetryAndEvidence(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) < 3 {
			w.WriteHeader(503)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	h := newTestHTTP(t)
	body, id, err := h.Get(context.Background(), "test", srv.URL)
	if err != nil || string(body) != "ok" || id == "" {
		t.Fatalf("err=%v body=%q", err, body)
	}
	items := h.Log.Items()
	if len(items) != 3 || items[2].Status != "200" || items[2].SHA256 != evidence.Hash([]byte("ok")) {
		t.Fatalf("evidence wrong: %+v", items)
	}
}

func TestHTTP404NoRetry(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&n, 1); w.WriteHeader(404) }))
	defer srv.Close()
	_, _, err := newTestHTTP(t).Get(context.Background(), "t", srv.URL)
	if se, ok := err.(*StatusError); !ok || se.Code != 404 || n != 1 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}

func TestCache(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&n, 1); fmt.Fprint(w, "data") }))
	defer srv.Close()
	h := NewHTTP(5*time.Second, "t", 0, NewCache(t.TempDir(), time.Hour), evidence.NewLog())
	for i := 0; i < 3; i++ {
		if b, _, err := h.Get(context.Background(), "t", srv.URL); err != nil || string(b) != "data" {
			t.Fatal(err)
		}
	}
	if n != 1 {
		t.Fatalf("server hit %d times, want 1", n)
	}
	if it := h.Log.Items(); !it[1].Cached {
		t.Fatal("second evidence should be marked cached")
	}
}

func TestRateGap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "x") }))
	defer srv.Close()
	h := NewHTTP(5*time.Second, "t", 60*time.Millisecond, nil, evidence.NewLog())
	start := time.Now()
	for i := 0; i < 3; i++ {
		h.Get(context.Background(), "t", srv.URL)
	}
	if time.Since(start) < 110*time.Millisecond {
		t.Fatalf("rate limit not applied: %v", time.Since(start))
	}
}

func TestRDAP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":["client transfer prohibited"],
"events":[{"eventAction":"registration","eventDate":"2010-03-04T12:00:00Z"},{"eventAction":"expiration","eventDate":"2030-03-04T12:00:00Z"},{"eventAction":"last changed","eventDate":"2025-01-02T00:00:00Z"}],
"nameservers":[{"ldhName":"NS2.EXAMPLE.NET"},{"ldhName":"ns1.example.net"}],
"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar LLC"]]]}]}`)
	}))
	defer srv.Close()
	r, _, err := RDAP{Base: srv.URL}.Lookup(context.Background(), newTestHTTP(t), "example.com")
	if err != nil || r.Registrar != "Example Registrar LLC" || r.Created.Year() != 2010 || r.Expires.Year() != 2030 ||
		len(r.Nameservers) != 2 || r.Nameservers[0] != "ns1.example.net" {
		t.Fatalf("rdap: %v %+v", err, r)
	}
}

// ---- DNS ----------------------------------------------------------------

type fakeResolver struct {
	hosts map[string][]string
	cname map[string]string
	mx    map[string][]*net.MX
	ns    map[string][]*net.NS
	txt   map[string][]string
}

func nf(name string) error { return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true} }

func (f *fakeResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := f.hosts[h]; ok {
		return v, nil
	}
	return nil, nf(h)
}
func (f *fakeResolver) LookupCNAME(_ context.Context, h string) (string, error) {
	if v, ok := f.cname[h]; ok {
		return v + ".", nil
	}
	return h + ".", nil
}
func (f *fakeResolver) LookupMX(_ context.Context, h string) ([]*net.MX, error) {
	if v, ok := f.mx[h]; ok {
		return v, nil
	}
	return nil, nf(h)
}
func (f *fakeResolver) LookupNS(_ context.Context, h string) ([]*net.NS, error) {
	if v, ok := f.ns[h]; ok {
		return v, nil
	}
	return nil, nf(h)
}
func (f *fakeResolver) LookupTXT(_ context.Context, h string) ([]string, error) {
	if v, ok := f.txt[h]; ok {
		return v, nil
	}
	return nil, nf(h)
}

func TestDNSHostAndApex(t *testing.T) {
	r := &fakeResolver{
		hosts: map[string][]string{"www.example.com": {"93.184.216.34", "2606:2800::1"}},
		cname: map[string]string{"dangling.example.com": "gone.github.io"},
		mx:    map[string][]*net.MX{"example.com": {{Host: "aspmx.l.google.com.", Pref: 1}}},
		ns:    map[string][]*net.NS{"example.com": {{Host: "ns1.example.net."}}},
		txt: map[string][]string{
			"example.com":        {"v=spf1 include:_spf.google.com ~all", "google-site-verification=abc"},
			"_dmarc.example.com": {"v=DMARC1; p=none"},
		},
	}
	d := &DNS{R: r, Timeout: time.Second, Log: evidence.NewLog()}
	rec, id := d.Host(context.Background(), "www.example.com")
	if rec.Status != "ok" || len(rec.A) != 1 || len(rec.AAAA) != 1 || rec.CNAME != "" || id == "" {
		t.Fatalf("host: %+v", rec)
	}
	rec, _ = d.Host(context.Background(), "dangling.example.com")
	if rec.Status != "nxdomain" || rec.CNAME != "gone.github.io" {
		t.Fatalf("dangling: %+v", rec)
	}
	ap := d.Apex(context.Background(), "example.com")
	if len(ap.SPF) != 1 || ap.DMARC != "v=DMARC1; p=none" || len(ap.MX) != 1 || len(ap.NS) != 1 {
		t.Fatalf("apex: %+v", ap)
	}
	if strings.Join(ap.Services, ",") != "Google (Workspace / Search Console),Google Workspace mail" {
		t.Fatalf("services: %v", ap.Services)
	}
	if ips, _, _ := d.Wildcard(context.Background(), "example.com"); ips != nil {
		t.Fatalf("no wildcard expected: %v", ips)
	}
	r.hosts["*"] = nil
	reg, _ := d.Registration(context.Background(), "example.com")
	if len(reg.NS) != 1 || len(reg.MX) != 1 {
		t.Fatalf("registration: %+v", reg)
	}
	if reg, _ := d.Registration(context.Background(), "nothere.com"); len(reg.NS)+len(reg.A) != 0 {
		t.Fatal("should be unregistered")
	}
}

func TestProviderForCNAME(t *testing.T) {
	if n, tk, ok := ProviderForCNAME("foo.github.io."); !ok || n != "GitHub Pages" || !tk {
		t.Fatal("github.io")
	}
	if _, _, ok := ProviderForCNAME("evilgithub.io"); ok {
		t.Fatal("suffix match must respect label boundary")
	}
}

// ---- Probe --------------------------------------------------------------

func TestDetectTech(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx/1.18.0")
	h.Set("Cf-Ray", "abc")
	h.Add("Set-Cookie", "PHPSESSID=1; path=/")
	got := strings.Join(DetectTech(h, `<meta name="generator" content="WordPress 6.4"><link href="/wp-content/x.css">`), "|")
	for _, want := range []string{"Cloudflare", "Server: nginx/1.18.0", "PHP", "WordPress", "Generator: WordPress 6.4"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestProbeHTTPAndTLS(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestSrv/1.0")
		w.Header().Set("Location", "https://elsewhere.example/")
		w.WriteHeader(301)
	}))
	defer plain.Close()
	log := evidence.NewLog()
	w, id, err := probeURL(context.Background(), plain.URL+"/", "127.0.0.1", 3*time.Second, "t", log)
	if err != nil || w.Status != 301 || w.Redirect != "https://elsewhere.example/" || id == "" || len(w.MissingHeaders) == 0 {
		t.Fatalf("plain: %v %+v", err, w)
	}
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><title>  Hello \n World </title></html>")
	}))
	secure.TLS = &tls.Config{}
	secure.StartTLS()
	defer secure.Close()
	w, _, err = probeURL(context.Background(), secure.URL+"/", "127.0.0.1", 3*time.Second, "t", log)
	// A self-signed certificate must not yield body-derived observations;
	// only the certificate inspection result is retained.
	if err != nil || w.TLS == nil || w.TLS.Problem == "" || w.Title != "" || w.Server != "" {
		t.Fatalf("tls: %v %+v %+v", err, w, w.TLS)
	}
}

func TestForEach(t *testing.T) {
	var sum int64
	ForEach(context.Background(), 4, 100, func(i int) { atomic.AddInt64(&sum, int64(i)) })
	if sum != 4950 {
		t.Fatalf("sum=%d", sum)
	}
}

// rotatingResolver answers every unknown name from a rotating pool, like a
// CDN-backed wildcard: successive queries return different addresses.
type rotatingResolver struct {
	fakeResolver
	n    int
	pool []string
}

func (r *rotatingResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	ip := r.pool[r.n%len(r.pool)]
	r.n++
	return []string{ip}, nil
}

func TestWildcardRotatingPoolUnion(t *testing.T) {
	r := &rotatingResolver{pool: []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}}
	d := &DNS{R: r, Timeout: time.Second, Log: evidence.NewLog()}
	ips, _, _ := d.Wildcard(context.Background(), "example.com")
	if len(ips) != 4 {
		t.Fatalf("expected the union of the pool, got %v", ips)
	}
}
