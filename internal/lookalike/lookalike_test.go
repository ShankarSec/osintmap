package lookalike

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/evidence"
	"osintmap/internal/logger"
	"osintmap/internal/model"
)

func domains(c []Candidate) map[string]string {
	m := map[string]string{}
	for _, x := range c {
		m[x.Domain] = x.Technique
	}
	return m
}

func TestGenerateTechniques(t *testing.T) {
	m := domains(Generate("example.com", nil, 0))
	want := map[string]string{
		"exmple.com":        "omission",
		"exaample.com":      "repetition",
		"examlpe.com":       "transposition",
		"ex-ample.com":      "hyphenation",
		"example.net":       "tld-swap",
		"example-login.com": "combosquat",
		"examplea.com":      "addition",
		"ex.ample.com":      "subdomain",
		"exampie.com":       "homoglyph", // l -> i
		"rnail.com":         "",          // sanity: should NOT exist
	}
	for d, tech := range want {
		got, ok := m[d]
		if tech == "" {
			if ok {
				t.Errorf("%s should not be generated", d)
			}
			continue
		}
		if !ok || got != tech {
			t.Errorf("%s: want technique %q, got %q (present=%v)", d, tech, got, ok)
		}
	}
	if _, ok := m["example.com"]; ok {
		t.Error("original domain must not be a candidate")
	}
	// at least one IDN homograph, punycode encoded
	idn := 0
	for d := range m {
		if strings.HasPrefix(d, "xn--") {
			idn++
		}
	}
	if idn == 0 {
		t.Error("expected punycode homoglyph candidates")
	}
}

func TestGenerateMaxAndTechniqueFilter(t *testing.T) {
	c := Generate("example.com", nil, 50)
	if len(c) != 50 {
		t.Fatalf("max not applied: %d", len(c))
	}
	seen := map[string]bool{}
	for _, x := range c {
		seen[x.Technique] = true
	}
	if len(seen) < 10 {
		t.Errorf("round robin should cover many techniques, got %d", len(seen))
	}
	only := Generate("example.com", []string{"omission"}, 0)
	for _, x := range only {
		if x.Technique != "omission" {
			t.Fatalf("filter ignored: %+v", x)
		}
	}
	if len(Generate("example.co.uk", []string{"tld-swap"}, 0)) == 0 {
		t.Error("multi-part TLD should work")
	}
	for _, x := range Generate("example.co.uk", []string{"omission"}, 3) {
		if !strings.HasSuffix(x.Domain, ".co.uk") {
			t.Errorf("tld lost: %s", x.Domain)
		}
	}
}

func TestScore(t *testing.T) {
	now := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	fresh := now.Add(-3 * 24 * time.Hour)
	c := model.LookalikeCandidate{Registered: true, A: []string{"1.1.1.1"}, MX: []string{"10 mx"}, LatestCert: &fresh, Technique: "homoglyph", Unicode: "exаmple.com"}
	Score(&c, now)
	if c.Level != "high" || !c.FreshCert || c.Score < 85 {
		t.Fatalf("expected high: %+v", c)
	}
	c = model.LookalikeCandidate{Registered: true, NS: []string{"ns"}, Technique: "omission"}
	Score(&c, now)
	if c.Level != "low" || c.Score != 25 {
		t.Fatalf("expected low/25: %+v", c)
	}
	c = model.LookalikeCandidate{Registered: false}
	Score(&c, now)
	if c.Level != "none" {
		t.Fatal("unregistered must be none")
	}
	c = model.LookalikeCandidate{Registered: true, LikelyOwned: true, MX: []string{"x"}}
	Score(&c, now)
	if c.Level != "owned" {
		t.Fatal("owned must win")
	}
}

type fake struct{ registered map[string]bool }

func (f *fake) LookupHost(_ context.Context, h string) ([]string, error) {
	if h == "example.com" {
		return []string{"9.9.9.9"}, nil
	}
	if f.registered[h] {
		return []string{"6.6.6.6"}, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: h}
}
func (f *fake) LookupCNAME(_ context.Context, h string) (string, error) { return h + ".", nil }
func (f *fake) LookupMX(_ context.Context, h string) ([]*net.MX, error) {
	if h == "exmple.com" {
		return []*net.MX{{Host: "mail.evil.test.", Pref: 10}}, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: h}
}
func (f *fake) LookupNS(_ context.Context, h string) ([]*net.NS, error) {
	if f.registered[h] || h == "example.com" {
		return []*net.NS{{Host: "ns.parking.test."}}, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: h}
}
func (f *fake) LookupTXT(_ context.Context, h string) ([]string, error) { return nil, nil }

func TestRunEndToEnd(t *testing.T) {
	crt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[{"not_before":"%s","not_after":"2030-01-01T00:00:00"}]`, time.Now().UTC().Add(-48*time.Hour).Format("2006-01-02T15:04:05"))
	}))
	defer crt.Close()
	ev := evidence.NewLog()
	f := &fake{registered: map[string]bool{"exmple.com": true, "examlpe.com": true, "example.net": true}}
	h := collect.NewHTTP(5*time.Second, "t", 0, nil, ev)
	dnsr := &collect.DNS{R: f, Timeout: time.Second, Log: ev}
	scan, err := Run(context.Background(), Deps{
		DNS: dnsr, HTTP: h, Log: logger.NewWriter(logger.Quiet, nil, nil), Evidence: ev,
		CrtBase: crt.URL, Workers: 8, Tool: "test",
	}, Options{Domain: "example.com", Max: 0, CertChecks: true, OwnNS: []string{"ns.own.test"}, OwnIPs: []string{"9.9.9.9"}})
	if err != nil {
		t.Fatal(err)
	}
	if scan.Registered != 3 {
		t.Fatalf("registered=%d", scan.Registered)
	}
	first := scan.Candidates[0]
	if first.Domain != "exmple.com" || first.Level != "high" && first.Level != "medium" || len(first.MX) != 1 || !first.FreshCert {
		t.Fatalf("top candidate wrong: %+v", first)
	}
	for _, c := range scan.Candidates {
		if c.Registered && len(c.Evidence) == 0 {
			t.Errorf("%s has no evidence", c.Domain)
		}
	}
}
