package ipintel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		ip       string
		version  string
		category string
		global   bool
	}{
		{"1.1.1.1", "ipv4", "public", true},
		{"8.8.8.8", "ipv4", "public", true},
		{"10.0.0.1", "ipv4", "private", false},
		{"172.16.5.5", "ipv4", "private", false},
		{"192.168.1.1", "ipv4", "private", false},
		{"127.0.0.1", "ipv4", "loopback", false},
		{"169.254.169.254", "ipv4", "link-local", false},
		{"100.64.0.1", "ipv4", "cgnat", false},
		{"192.0.2.1", "ipv4", "documentation", false},
		{"198.18.0.1", "ipv4", "benchmark", false},
		{"224.0.0.1", "ipv4", "multicast", false},
		{"0.0.0.0", "ipv4", "reserved", false},
		{"240.0.0.1", "ipv4", "reserved", false},
		{"2606:4700:4700::1111", "ipv6", "public", true},
		{"::1", "ipv6", "loopback", false},
		{"fe80::1", "ipv6", "link-local", false},
		{"fc00::1", "ipv6", "unique-local", false},
		{"fd12:3456::1", "ipv6", "unique-local", false},
		{"2001:db8::1", "ipv6", "documentation", false},
		{"ff02::1", "ipv6", "multicast", false},
		{"::", "ipv6", "unspecified", false},
		{"::ffff:127.0.0.1", "ipv4", "loopback", false},
		{"not-an-ip", "invalid", "invalid", false},
		{"999.1.1.1", "invalid", "invalid", false},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			got := Classify(tc.ip)
			if got.Version != tc.version || got.Category != tc.category || got.GloballyOK != tc.global {
				t.Fatalf("got %+v, want %s/%s/%t", got, tc.version, tc.category, tc.global)
			}
			if got.Explanation == "" {
				t.Error("missing explanation")
			}
		})
	}
}

type fakeGetter struct {
	byURL map[string][]byte
	err   map[string]error
	calls []string
}

func (f *fakeGetter) Get(_ context.Context, _, rawURL string) ([]byte, string, error) {
	f.calls = append(f.calls, rawURL)
	if err := f.err[rawURL]; err != nil {
		return nil, "", err
	}
	return f.byURL[rawURL], "E1", nil
}

var fixedNow = func() time.Time { return time.Date(2026, 11, 18, 15, 0, 0, 0, time.UTC) }

func TestEnrichSuccess(t *testing.T) {
	g := &fakeGetter{
		byURL: map[string][]byte{
			rdapBase + "1.1.1.1":     []byte(`{"name":"APNIC-AP","handle":"1.1.1.0 - 1.1.1.255","startAddress":"1.1.1.0","endAddress":"1.1.1.255"}`),
			ripeStatBase + "1.1.1.1": []byte(`{"status":"OK","data":{"resource":"1.1.1.0/24","announced":true,"asns":[{"asn":13335,"holder":"CLOUDFLARENET - Cloudflare, Inc."}]}}`),
		},
	}
	c := Client{
		Lookup: func(_ context.Context, addr string) ([]string, error) { return []string{"one.one.one.one."}, nil },
		HTTP:   g, Now: fixedNow,
	}
	o := c.Enrich(context.Background(), "1.1.1.1")
	if o.Source != "rdap+ripestat" || o.PTRStatus != "ok" || len(o.PTR) != 1 {
		t.Fatalf("source/ptr: %+v", o)
	}
	if o.Network == nil || o.Network.Name != "APNIC-AP" || o.Network.Prefix != "1.1.1.0 – 1.1.1.255" {
		t.Errorf("network: %+v", o.Network)
	}
	if o.ASN == nil || o.ASN.Number != "AS13335" || o.ASN.Name != "CLOUDFLARENET - Cloudflare, Inc." {
		t.Errorf("asn: %+v", o.ASN)
	}
	if len(o.Evidence) != 2 || o.Evidence[0].SHA256 == "" {
		t.Errorf("evidence: %+v", o.Evidence)
	}
	if len(o.Limitations) == 0 {
		t.Error("missing limitations")
	}
	if len(g.calls) != 2 {
		t.Errorf("provider calls: %v", g.calls)
	}
}

func TestEnrichFailuresAreEvidenceNotInvention(t *testing.T) {
	// Provider failure: no invented ASN/network, warnings are recorded.
	g := &fakeGetter{err: map[string]error{rdapBase + "8.8.8.8": errors.New("timeout"), ripeStatBase + "8.8.8.8": errors.New("429")}}
	c := Client{HTTP: g, Now: fixedNow}
	o := c.Enrich(context.Background(), "8.8.8.8")
	if o.ASN != nil || o.Network != nil || len(o.Warnings) != 2 {
		t.Fatalf("failure was misrepresented: %+v", o)
	}

	// Malformed provider response must be rejected, not partially trusted.
	g2 := &fakeGetter{byURL: map[string][]byte{
		rdapBase + "9.9.9.9":     []byte(`not JSON`),
		ripeStatBase + "9.9.9.9": []byte(`{"status":"ERROR","data":{}}`),
	}}
	o2 := Client{HTTP: g2, Now: fixedNow}.Enrich(context.Background(), "9.9.9.9")
	if o2.ASN != nil || len(o2.Warnings) < 2 {
		t.Errorf("malformed provider response accepted: %+v", o2)
	}

	// Private addresses are classified locally and never sent to a provider.
	g3 := &fakeGetter{}
	o3 := Client{HTTP: g3, Now: fixedNow}.Enrich(context.Background(), "10.0.0.1")
	if len(g3.calls) != 0 || o3.Source != "local" {
		t.Errorf("private IP was sent to a provider: %v %+v", g3.calls, o3)
	}
}

func TestEnrichReverseDNSFailure(t *testing.T) {
	c := Client{
		Lookup: func(context.Context, string) ([]string, error) { return nil, errors.New("SERVFAIL") },
		Now:    fixedNow,
	}
	o := c.Enrich(context.Background(), "1.1.1.1")
	if o.PTRStatus != "error" || len(o.PTR) != 0 || len(o.Warnings) == 0 {
		t.Fatalf("PTR error mishandled: %+v", o)
	}
	o2 := Client{Lookup: func(context.Context, string) ([]string, error) { return nil, nil }, Now: fixedNow}.
		Enrich(context.Background(), "1.1.1.1")
	if o2.PTRStatus != "no-ptr" {
		t.Errorf("missing PTR misreported as %q", o2.PTRStatus)
	}
}

func TestProviderURLsAreFixed(t *testing.T) {
	// No configuration surface may inject an arbitrary provider URL.
	if !strings.HasPrefix(rdapBase, "https://rdap.org/") || !strings.HasPrefix(ripeStatBase, "https://stat.ripe.net/data/prefix-overview/") {
		t.Fatal("provider base changed to an unexpected host")
	}
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"1.1.1.1", "::1", "not-an-ip", "::ffff:10.0.0.1", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c := Classify(s)
		if c.Explanation == "" || c.Version == "" || c.Category == "" {
			t.Fatalf("incomplete classification for %q: %+v", s, c)
		}
	})
}

func BenchmarkClassify(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Classify("2606:4700:4700::1111")
	}
}
