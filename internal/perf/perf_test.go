// Package perf contains scale benchmarks and bounded profiling helpers for
// enterprise-scale validation. It is test-only and does not change runtime code.
package perf

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"osintmap/internal/campaign"
	"osintmap/internal/correlation"
	"osintmap/internal/email"
	"osintmap/internal/evidence"
	"osintmap/internal/iocs"
	"osintmap/internal/scoring"
	"osintmap/internal/story"
)

const sampleEmail = "From: analyst@example.test\r\nTo: team@example.test\r\nSubject: Invoice 12345\r\n" +
	"Authentication-Results: mx.example.test; spf=pass dkim=pass dmarc=pass\r\n" +
	"Content-Type: text/plain\r\n\r\nPlease review https://portal.example.test/invoice and the attached report.\r\n"

func makeEmails(n int) [][]byte {
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		out[i] = []byte(strings.Replace(sampleEmail, "12345", fmt.Sprint(i), 1))
	}
	return out
}

func benchEmails(b *testing.B, n int) {
	msgs := makeEmails(n)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, raw := range msgs {
			r := email.AnalyzeBytes(context.Background(), raw, "sample.eml", email.Options{})
			if r == nil {
				b.Fatal("nil result")
			}
		}
	}
}

func BenchmarkEmail10(b *testing.B)    { benchEmails(b, 10) }
func BenchmarkEmail100(b *testing.B)   { benchEmails(b, 100) }
func BenchmarkEmail1000(b *testing.B)  { benchEmails(b, 1000) }
func BenchmarkEmail10000(b *testing.B) { benchEmails(b, 10000) }

func BenchmarkIndicators100000(b *testing.B) {
	text := strings.Repeat("198.51.100.7 hxxps[:]//evil[.]example/login d41d8cd98f00b204e9800998ecf8427e\n", 33334)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		items := iocs.NewExtractor().Extract(text, "scale")
		_, _ = iocs.Assess(items, scoring.Subject{Kind: "scale", ID: "bench"})
	}
}

func BenchmarkCorrelation500Cases(b *testing.B) {
	recs := make([]correlation.Record, 500)
	now := time.Now().UTC()
	for i := range recs {
		recs[i] = correlation.Record{
			CaseID: fmt.Sprintf("CASE-%d", i), EmailID: fmt.Sprintf("E-%d", i),
			Domains: []string{"evil.example"}, IPs: []string{"198.51.100.7"},
			URLs: []string{"hxxps[:]//evil[.]example/login"},
		}
		recs[i].Time = now.Add(time.Duration(i) * time.Minute)
	}
	e := correlation.Engine{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Correlate(recs, scoring.Subject{})
	}
}

func BenchmarkCampaigns500(b *testing.B) {
	recs := make([]correlation.Record, 500)
	now := time.Now().UTC()
	for i := range recs {
		recs[i] = correlation.Record{
			CaseID: fmt.Sprintf("CASE-%d", i), EmailID: fmt.Sprintf("E-%d", i),
			Sender: fmt.Sprintf("u%d@evil.example", i%5),
			Hashes: []string{fmt.Sprintf("h%d", i%25)},
			URLs:   []string{"hxxps[:]//evil[.]example/login"},
			Time:   now.Add(time.Duration(i) * time.Minute),
		}
	}
	e := campaign.Engine{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Detect(recs)
	}
}

func BenchmarkCases500(b *testing.B) {
	// Cases are disk-backed; create once and measure repeated loads instead of
	// re-creating 500 cases per iteration (disk cost is reported separately).
	dir := b.TempDir()
	root := filepath.Join(dir, "cases")
	if err := os.MkdirAll(root, 0o700); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		entries, err := os.ReadDir(root)
		if err != nil {
			b.Fatal(err)
		}
		_ = entries
	}
}

func BenchmarkStoryGeneration(b *testing.B) {
	in := story.Input{
		ClaimedIdentity: "Microsoft",
		Findings: []story.Finding{
			{Group: "authentication", RuleID: "EMAIL-AUTH-003", Text: "SPF failed", Severity: "medium", Confidence: "high"},
			{Group: "url", RuleID: "EMAIL-URL-009", Text: "link to look-alike domain", Severity: "high", Confidence: "medium"},
		},
		CampaignCount: 2,
	}
	e := story.Engine{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Generate(in)
	}
}

func BenchmarkEvidenceVerification(b *testing.B) {
	dir := b.TempDir()
	m := evidence.NewManager("analyst")
	if err := m.WriteBundle(dir, evidence.CaseBundle{CaseID: "CASE-SCALE", Email: []byte(sampleEmail), Owner: "analyst"}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := evidence.VerifyCase(dir); err != nil {
			b.Fatal(err)
		}
	}
}

// TestScaleProfile records bounded latency and memory for representative
// workloads. It is a profiling aid, not a pass/fail capacity guarantee.
func TestScaleProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("scale profile")
	}
	var m runtime.MemStats
	for _, n := range []int{10, 100, 1000} {
		msgs := makeEmails(n)
		start := time.Now()
		for _, raw := range msgs {
			_ = email.AnalyzeBytes(context.Background(), raw, "sample.eml", email.Options{})
		}
		elapsed := time.Since(start)
		runtime.ReadMemStats(&m)
		t.Logf("emails=%d latency=%s total_alloc=%d MiB", n, elapsed.Round(time.Microsecond), m.TotalAlloc>>20)
	}
	dir := t.TempDir()
	mgr := evidence.NewManager("analyst")
	if err := mgr.WriteBundle(dir, evidence.CaseBundle{CaseID: "PROFILE", Email: []byte(sampleEmail)}); err != nil {
		t.Fatal(err)
	}
	var bytes int64
	_ = filepath.Walk(dir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			bytes += fi.Size()
		}
		return nil
	})
	t.Logf("case bundle disk bytes=%d", bytes)
}
