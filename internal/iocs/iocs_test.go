package iocs

import (
	"strings"
	"sync"
	"testing"

	"osintmap/internal/scoring"
)

const sprint3Sample = `
From: analyst@example.com
URL: https://evil[.]example/login and hxxp[:]//198.51.100.9/bad
IPv4 198.51.100.77, IPv6 2001:db8::5
MD5 d41d8cd98f00b204e9800998ecf8427e
SHA1 da39a3ee5e6b4b0d3255bfef95601890afd80709
SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
BTC 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
ETH 0x52908400098527886E0F7030069857D2E4169EE7
XMR XMR_TOKEN
TG @phish_ops_2026  DC 123456789012345678
Phone +1 (555) 123-4567  user: administrator
Host SRV-01.internal  File invoice.pdf.exe
Reg HKLM\Software\Evil\Run  Win C:\Windows\System32\evil.dll
Linux /etc/shadow /var/tmp/x  Mutex mutex_global_abc123
Social https://github.com/phish_actor
`

// sprint3Text substitutes a length-correct Monero vector into the sample.
var sprint3Text = strings.Replace(sprint3Sample, "XMR_TOKEN", "4A"+strings.Repeat("b", 93), 1)

func TestExtractAllTypes(t *testing.T) {
	items := NewExtractor().Extract(sprint3Text, "email-1")
	got := map[Type]bool{}
	for _, in := range items {
		got[in.Type] = true
		if in.Value == "" || in.RawHash == "" {
			t.Fatalf("incomplete indicator: %+v", in)
		}
		if strings.Contains(in.Value, "example.com") && !strings.Contains(in.Value, "[.]") {
			t.Fatalf("value not defanged: %q", in.Value)
		}
	}
	for _, typ := range []Type{
		TypeIPv4, TypeIPv6, TypeDomain, TypeURL, TypeEmail, TypeMD5, TypeSHA1,
		TypeSHA256, TypeBitcoin, TypeEthereum, TypeMonero, TypeTelegram,
		TypeDiscord, TypePhone, TypeUsername, TypeSocial, TypeFilename,
		TypeRegistryKey, TypeWindowsPath, TypeLinuxPath, TypeMutex,
	} {
		if !got[typ] {
			t.Errorf("type %s not extracted", typ)
		}
	}
	if !got[TypeSHA512] {
		// SHA-512 is exercised separately with a full-length vector below.
		t.Log("sha512 absent from mixed sample (expected: no 128-hex token)")
	}
}

func TestExtractSHA512(t *testing.T) {
	v := strings.Repeat("ab", 64)
	items := NewExtractor().Extract(v, "text")
	found := false
	for _, in := range items {
		if in.Type == TypeSHA512 {
			found = true
		}
	}
	if !found {
		t.Fatal("sha512 not extracted")
	}
}

func TestValidationAndRiskFactors(t *testing.T) {
	items := NewExtractor().Extract(sprint3Text, "email-1")
	items = append(items, Indicator{Type: TypeMD5, Value: "abcd", RawHash: "x", Source: "email-1"})
	items = append(items, items[0])
	validated, a := Assess(items, scoring.Subject{Kind: "ioc-set", ID: "case-1"})
	if a == nil || a.Subject.ID != "case-1" {
		t.Fatal("assessment missing")
	}
	statuses := map[Validation]bool{}
	for _, in := range validated {
		statuses[in.Validation] = true
	}
	if !statuses[Malformed] || !statuses[Duplicate] {
		t.Fatalf("expected malformed and duplicate statuses, got %v", statuses)
	}
	codes := map[string]bool{}
	for _, f := range a.Factors {
		if f.IsCap() {
			continue
		}
		codes[f.Code] = true
		if f.Severity == "" || f.Confidence == "" || f.Explanation == "" || len(f.Evidence) == 0 {
			t.Fatalf("incomplete factor: %+v", f)
		}
	}
	if !codes["IOC-MALFORMED"] || !codes["IOC-DUPLICATE"] {
		t.Fatalf("missing quality factors: %v", codes)
	}
}

func TestDefangedInput(t *testing.T) {
	items := NewExtractor().Extract(" See hxxps[:]//evil[.]example/login ", "html")
	found := false
	for _, in := range items {
		if in.Type == TypeURL && strings.Contains(in.Value, "hxxps") {
			found = true
			if in.Validation != DefangedValue {
				t.Fatalf("defanged status missing: %+v", in)
			}
		}
		if strings.Contains(in.Value, "https://") {
			t.Fatalf("live URL leaked: %q", in.Value)
		}
	}
	if !found {
		t.Fatal("defanged URL not extracted")
	}
}

func TestFalsePositives(t *testing.T) {
	items := NewExtractor().Extract("version 1.2.3.4 is fine; 999.999.999.999 is not; localhost", "text")
	for _, in := range items {
		if in.Type == TypeIPv4 && in.Value == "999[.]999[.]999[.]999" {
			t.Fatal("invalid IPv4 accepted")
		}
	}
}

func TestCorrelateGraph(t *testing.T) {
	text := "From: user@example.com\nhttps://evil.example/login 198.51.100.77\n" + strings.Repeat("a", 64) + " invoice.pdf.exe"
	items := EnrichAll(NewExtractor().Extract(text, "mail-1"))
	g := Correlate(items, "CASE-1", "CAMP-1")
	if len(g.Nodes) == 0 || len(g.Edges) == 0 {
		t.Fatal("empty graph")
	}
	verbs := map[string]bool{}
	for _, e := range g.Edges {
		verbs[e.Type] = true
		if e.From == "" || e.To == "" || len(e.Evidence) == 0 {
			t.Fatalf("incomplete edge: %+v", e)
		}
	}
	for _, want := range []string{RelDelivers, RelReferences, RelResolvesTo, RelContains, RelRelatedTo} {
		if !verbs[want] {
			t.Errorf("missing verb %s: %v", want, verbs)
		}
	}
	all := map[string]bool{}
	for _, v := range Verbs() {
		all[v] = true
	}
	if len(all) != 10 {
		t.Fatalf("expected 10 relationship verbs, got %d", len(all))
	}
}

func TestEnrichmentOffline(t *testing.T) {
	items := EnrichAll(NewExtractor().Extract("https://sub.example.co.uk/x 8.8.8.8 127.0.0.1", "scan"))
	for _, in := range items {
		if in.Enrichment == nil {
			t.Fatalf("no enrichment for %s", in.Type)
		}
		if in.Type == TypeIPv4 && in.Enrichment.IPClass == "" {
			t.Fatalf("no ip class for %s", in.Value)
		}
		if in.Type == TypeURL && in.Enrichment.Registrable == "" {
			t.Fatalf("no registrable domain for %s", in.Value)
		}
	}
}

func TestLargeDatasetAndBounds(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 4000; i++ {
		b.WriteString("198.51.100.7 https://example.test/a SPD-01.internal\n")
	}
	items := NewExtractor().Extract(b.String(), "large")
	if len(items) > MaxIndicators {
		t.Fatalf("too many indicators: %d", len(items))
	}
	_ = Correlate(items, "", "")
}

func TestConcurrentExtraction(t *testing.T) {
	var wg sync.WaitGroup
	e := NewExtractor()
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if len(e.Extract(sprint3Text, "race")) == 0 {
				t.Error("no indicators")
			}
		}()
	}
	wg.Wait()
}

func BenchmarkExtract(b *testing.B) {
	e := NewExtractor()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Extract(sprint3Text, "bench")
	}
}
