package email

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/brand"
	"osintmap/internal/config"
	"osintmap/internal/defang"
)

var phase1Now = func() time.Time { return time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC) }

func analyzeFixture(t *testing.T, path string) *Result {
	t.Helper()
	r := AnalyzeFile(context.Background(), path, Options{Now: phase1Now})
	if r.Error != "" {
		t.Fatalf("analyse %s: %s", path, r.Error)
	}
	return r
}

// ---- Phase 1A: structured findings --------------------------------------------

func TestStructuredFindingsShape(t *testing.T) {
	r := analyzeFixture(t, "../../testdata/emails/phish-paypal-1.eml")
	if len(r.Findings) == 0 {
		t.Fatal("expected structured findings for the phishing fixture")
	}
	allowedSev := map[string]bool{"high": true, "medium": true, "low": true, "info": true}
	allowedConf := map[string]bool{"high": true, "medium": true, "low": true}
	groups := map[string]bool{}
	for _, f := range r.Findings {
		if f.RuleID == "" || f.Finding == "" || f.Source == "" || f.Explanation == "" || f.Recommendation == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
		if !allowedSev[f.Severity] {
			t.Errorf("bad severity %q on %s", f.Severity, f.RuleID)
		}
		if !allowedConf[f.Confidence] {
			t.Errorf("bad confidence %q on %s", f.Confidence, f.RuleID)
		}
		if !defang.IsDefanged(f.Finding) {
			t.Errorf("finding is not defanged: %s", f.Finding)
		}
		for _, e := range f.Evidence {
			if !defang.IsDefanged(e) {
				t.Errorf("evidence is not defanged: %s", e)
			}
		}
		groups[f.Group] = true
	}
	for _, want := range []string{"authentication", "identity", "url", "attachment"} {
		if !groups[want] {
			t.Errorf("missing finding group %q (got %v)", want, groups)
		}
	}
	// A passing SPF/DKIM/DMARC must not produce an auth-failure claim.
	clean := analyzeFixture(t, "../../testdata/emails/clean.eml")
	for _, f := range clean.Findings {
		if f.Group == "authentication" {
			t.Errorf("authenticated legitimate mail produced an authentication finding: %+v", f)
		}
	}
}

func TestStructuredFindingsKeepScoreUnchanged(t *testing.T) {
	// Findings are additive: reasons (and therefore the score) must stay the
	// same as before the structured representation was introduced.
	r := analyzeFixture(t, "../../testdata/emails/phish-paypal-1.eml")
	if r.Score < PhishingFrom || len(r.Reasons) == 0 {
		t.Fatalf("score=%d reasons=%d", r.Score, len(r.Reasons))
	}
	if len(r.Findings) < len(r.Reasons)/2 {
		t.Fatalf("too few structured findings (%d) for %d reasons", len(r.Findings), len(r.Reasons))
	}
}

// ---- Phase 1B: URL and Unicode evidence ---------------------------------------

func TestURLAnalysisEvidence(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantFlg    []string
		notFlg     []string
		wantInNorm string
	}{
		{name: "normal https", raw: "https://example.com/a/b?q=1#f", notFlg: []string{"unicode-host", "double-encoded-url"}},
		{name: "http default port", raw: "http://example.com:80/x", wantInNorm: "hxxp[:]//example[.]com/x"},
		{name: "unicode host", raw: "https://пример.рф/login", wantFlg: []string{"unicode-host"}, notFlg: []string{"mixed-script-host"}},
		{name: "mixed script", raw: "https://рауpal.example/x", wantFlg: []string{"mixed-script-host"}},
		{name: "punycode", raw: "https://xn--e1afmkfd.xn--p1ai/x", wantFlg: []string{"punycode-host"}},
		{name: "percent encoded host", raw: "http://%65vil%2Ecom/", wantFlg: []string{"percent-encoded-host"}},
		{name: "double encoded", raw: "http://%2565vil.com/", wantFlg: []string{"double-encoded-url"}},
		{name: "html entity", raw: "http://&#x65;vil.com/", wantInNorm: "evil[.]com"},
		{name: "nested redirect", raw: "http://example.com/?url=https%3A%2F%2Fevil.example%2Fx", wantFlg: []string{"nested-url", "redirect-parameter"}},
		{name: "ipv4", raw: "http://192.0.2.1/a", notFlg: []string{"unicode-host"}},
		{name: "ipv6", raw: "http://[2001:db8::1]/a", notFlg: []string{"unicode-host"}},
		{name: "path traversal", raw: "http://example.com/..%2f..%2fetc/passwd", wantFlg: []string{"path-traversal"}},
		{name: "encoded control", raw: "http://example.com/a%00b", wantFlg: []string{"encoded-control-character"}},
		{name: "bidi control", raw: "http://example.com/a\u202eb", wantFlg: []string{"bidi-control"}},
		{name: "legitimate multilingual", raw: "https://例子.测试/页面", wantFlg: []string{"unicode-host"}, notFlg: []string{"mixed-script-host"}},
		{name: "query preserved", raw: "https://example.com/a?b=2&a=1", wantInNorm: "b=2&a=1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := AnalyzeURL(tc.raw)
			if a.RawSHA256 == "" || len(a.RawSHA256) != 64 {
				t.Fatalf("missing raw SHA-256: %q", a.RawSHA256)
			}
			if a.Normalized == "" {
				t.Fatalf("no normalized evidence for %q", tc.raw)
			}
			if !defang.IsDefanged(a.Normalized) {
				t.Fatalf("normalized value is live: %q", a.Normalized)
			}
			if tc.wantInNorm != "" && !strings.Contains(a.Normalized, tc.wantInNorm) {
				t.Errorf("normalized %q missing %q", a.Normalized, tc.wantInNorm)
			}
			for _, want := range tc.wantFlg {
				found := false
				for _, f := range a.Flags {
					if f == want {
						found = true
					}
				}
				if !found {
					t.Errorf("missing flag %q (got %v; transforms %v)", want, a.Flags, a.Transformations)
				}
			}
			for _, bad := range tc.notFlg {
				for _, f := range a.Flags {
					if f == bad {
						t.Errorf("unexpected flag %q in %v", bad, a.Flags)
					}
				}
			}
			if a.DecodeRounds > maxDecodeRounds {
				t.Errorf("unbounded decoding: %d rounds", a.DecodeRounds)
			}
		})
	}
}

func TestMalformedURLDoesNotPanic(t *testing.T) {
	for _, raw := range []string{"", "://", "http://[::1", "%", "http://%zz.example/", "http://a b.com/"} {
		a := AnalyzeURL(raw)
		if a.Normalized == "" {
			t.Errorf("no normalized evidence for %q", raw)
		}
	}
}

func TestURLInfoCarriesEvidence(t *testing.T) {
	r := analyzeFixture(t, "../../testdata/emails/phish-paypal-1.eml")
	found := 0
	for _, u := range r.URLs {
		if u.RawSHA256 == "" || u.Normalized == "" || u.ParsedHost == "" {
			t.Errorf("URL evidence missing: %+v", u)
		}
		found++
	}
	if found == 0 {
		t.Fatal("no URLs in the phishing fixture")
	}
	// The nested redirect parameter in the fixture must be decoded and recorded.
	seen := false
	for _, u := range r.URLs {
		for _, f := range u.Flags {
			if f == "redirect-parameter" || f == "nested-url" {
				seen = true
			}
		}
	}
	if !seen {
		t.Error("nested redirect in fixture was not detected")
	}
}

// ---- Phase 1D: configurable brand profiles ------------------------------------

func TestBrandProfiles(t *testing.T) {
	enabled := true
	disabled := false
	profiles := []brand.Profile{
		{ID: "zorblax", Name: "Zorblax", OfficialDomains: []string{"zorblax.example"},
			RegionalDomains: []string{"zorblax.co.uk"}, Subsidiaries: []string{"zorbmail.example"},
			EmailDomains: []string{"mail.zorblax.example"}, Keywords: []string{"zorblax"},
			SenderIdentities: []string{"alerts@zorblax.example"}, ImpersonationPatterns: []string{"zorblax-secure"},
			AuthorizedDomains: []string{"zorblax-mail.provider.example"}, Enabled: &enabled},
		{ID: "disabled-brand", Name: "Disabled Brand", OfficialDomains: []string{"disabled.example"}, Enabled: &disabled},
	}
	if err := brand.Validate(profiles); err != nil {
		t.Fatal(err)
	}
	d := NewDetectorWithProfiles(nil, nil, profiles)
	for _, host := range []string{"zorblax.example", "zorblax.co.uk", "zorbmail.example", "mail.zorblax.example", "zorblax-mail.provider.example"} {
		if !d.isLegit(registrable(host)) {
			t.Errorf("profile domain/whitelist not registered as legitimate: %s", host)
		}
	}
	if d.isLegit(registrable("disabled.example")) {
		t.Error("disabled profile was applied")
	}
	if b, ok := d.BrandInDomain("evil-zorblax.test"); !ok || b != "zorblax" {
		t.Errorf("user keyword inDomain: %q %v", b, ok)
	}
	if b, ok := d.BrandInDomain("zorblax.example"); ok {
		t.Errorf("official domain flagged as impersonation: %q", b)
	}
	if b, ok := d.BrandInName("Zorblax Secure Team", "random.evil.test"); !ok || b != "zorblax" && b != "zorblax-secure" {
		t.Errorf("display-name impersonation not detected: %q %v", b, ok)
	}
	d.build()
	if len(d.lookalike) == 0 {
		t.Error("no look-alike candidates generated for the profile")
	}
	for _, dom := range []string{"zorblax.example", "zorblax.co.uk"} {
		if _, ok := d.lookalike[dom]; ok {
			t.Errorf("official domain %s was flagged as its own look-alike", dom)
		}
	}
}

func TestBrandProfileConfigValidation(t *testing.T) {
	load := func(t *testing.T, body string) (config.Config, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "osintmap.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := config.Load(p)
		return cfg, err
	}
	valid := config.Config{BrandProfiles: []brand.Profile{{ID: "acme-1", Name: "Acme", OfficialDomains: []string{"acme.example"}, LastVerified: "2026-01-02"}}}
	vb, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := load(t, string(vb))
	if err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	if len(cfg.BrandProfiles) != 1 {
		t.Fatalf("profiles: %d", len(cfg.BrandProfiles))
	}
	for _, bad := range []string{
		`{"brand_profiles":[{"id":"BAD ID","name":"x"}]}`,
		`{"brand_profiles":[{"id":"a","name":"x"}]}`,
		`{"brand_profiles":[{"id":"a1","name":"x","last_verified":"18-01-2026"}]}`,
		`{"brand_profiles":[{"id":"a1","name":"x","official_domains":["not a domain"]}]}`,
		`{"brand_profiles":[{"id":"a1","name":"x"},{"id":"a1","name":"y"}]}`,
		`{"brand_profiles":[]} {"other":1}`,
		`{"unknown_key":1}`,
	} {
		if _, err := load(t, bad); err == nil {
			t.Errorf("invalid config accepted: %s", bad)
		}
	}
}

// ---- Phase 1C: MIME and attachment improvements --------------------------------

func TestMIMENestedMessageUnquotedAttributesAndMismatch(t *testing.T) {
	raw := "From: sender@example.com\r\nTo: victim@example.net\r\nSubject: MIME checks\r\n" +
		"Message-ID: <mime@example.com>\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n" +
		"--OUT\r\nContent-Type: message/rfc822\r\n\r\n" +
		"From: inner@inner.example\r\nSubject: forwarded\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n" +
		"<img src=http://tracker.evil.example/pixel>\r\n" +
		"<form action=http://harvest.evil.example/post><input name=u></form>\r\n" +
		"--OUT\r\nContent-Type: image/png; name=\"fake.png\"\r\n" +
		"Content-Disposition: attachment; filename=\"fake.png\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\nUEsDBAoAAAA=\r\n" + // PK zip magic
		"--OUT--\r\n"
	r := AnalyzeBytes(context.Background(), []byte(raw), "mime.eml", Options{Now: phase1Now})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	hosts := map[string]bool{}
	wheres := map[string]bool{}
	for _, u := range r.URLs {
		hosts[u.Domain] = true
		wheres[u.Where] = true
	}
	if !hosts["tracker[.]evil[.]example"] || !hosts["harvest[.]evil[.]example"] {
		t.Errorf("nested/unquoted URLs not extracted: %+v", r.URLs)
	}
	if !wheres["html-src"] || !wheres["form"] {
		t.Errorf("attribute locations missing: %+v", wheres)
	}
	if len(r.Attachments) != 1 {
		t.Fatalf("attachments: %d", len(r.Attachments))
	}
	mismatch := false
	for _, f := range r.Attachments[0].Flags {
		if strings.HasPrefix(f, "declared-content-type-mismatch") {
			mismatch = true
		}
	}
	if !mismatch {
		t.Errorf("declared image/png with ZIP magic not flagged: %v", r.Attachments[0].Flags)
	}
	foundNote := false
	for _, f := range r.Findings {
		if f.RuleID == "EMAIL-ATT-009" {
			foundNote = true
		}
	}
	if !foundNote {
		t.Error("content-type mismatch did not produce a structured finding")
	}
}

// ---- Fuzz and benchmarks ------------------------------------------------------

func FuzzAnalyzeBytes(f *testing.F) {
	seeds := []string{"", "From: a@b.test\r\nSubject: hi\r\n\r\nbody", "From: <a@b.test>\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x--\r\n"}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 { // bounded: hostile corpora must not exhaust memory
			t.Skip()
		}
		r := AnalyzeBytes(context.Background(), b, "fuzz.eml", Options{Now: phase1Now})
		if r == nil || r.Verdict == "" {
			t.Fatal("no result")
		}
		for _, fd := range r.Findings {
			if !defang.IsDefanged(fd.Finding) {
				t.Fatalf("live URL in finding: %s", fd.Finding)
			}
		}
		for _, u := range r.URLs {
			if !defang.IsDefanged(u.Defanged) || !defang.IsDefanged(u.Normalized) {
				t.Fatalf("live URL in result: %s / %s", u.Defanged, u.Normalized)
			}
		}
	})
}

func FuzzAnalyzeURL(f *testing.F) {
	for _, s := range []string{"https://example.com/", "http://%65vil%2Ecom/", "http://例子.测试/页面", "http://[::1]/", "%"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			t.Skip()
		}
		a := AnalyzeURL(s)
		if a.RawSHA256 == "" || a.Normalized == "" {
			t.Fatal("missing evidence")
		}
		if !defang.IsDefanged(a.Normalized) {
			t.Fatalf("live URL in normalized evidence: %s", a.Normalized)
		}
		if a.DecodeRounds > maxDecodeRounds {
			t.Fatalf("unbounded decode: %d", a.DecodeRounds)
		}
	})
}

func BenchmarkAnalyzeBytes(b *testing.B) {
	raw, err := os.ReadFile("../../testdata/emails/phish-paypal-1.eml")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		AnalyzeBytes(context.Background(), raw, "bench.eml", Options{Now: phase1Now})
	}
}

func BenchmarkAnalyzeURL(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		AnalyzeURL("http://example.com/redirect?url=https%3A%2F%2Fevil.example%2Flogin")
	}
}
