package correlation

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"osintmap/internal/iocs"
	"osintmap/internal/scoring"
)

func rec(caseID, emailID, domain, hash string, t time.Time) Record {
	return Record{
		CaseID: caseID, EmailID: emailID, Sender: domain,
		Domains: []string{domain}, IPs: []string{"198.51.100.7"},
		URLs:   []string{"hxxps[:]//evil[.]example/login"},
		Hashes: []string{hash}, Attachments: []string{"invoice.pdf.exe"},
		Time: t,
	}
}

func TestCrossCorrelation(t *testing.T) {
	now := time.Now().UTC()
	records := []Record{
		rec("CASE-1", "E1", "evil.example", "abc", now),
		rec("CASE-2", "E2", "evil.example", "abc", now.Add(time.Hour)),
		rec("CASE-2", "E3", "other.example", "def", now.Add(2*time.Hour)),
	}
	findings, a := (Engine{}).Correlate(records, scoring.Subject{Kind: "correlation", ID: "run"})
	if len(findings) == 0 {
		t.Fatal("no findings")
	}
	kinds := map[string]bool{}
	for _, f := range findings {
		kinds[f.Kind] = true
		if f.From == "" || f.To == "" || f.Reason == "" || len(f.Evidence) == 0 {
			t.Fatalf("incomplete finding: %+v", f)
		}
	}
	for _, want := range []string{"cross-case", "cross-investigation", "cross-email", "cross-domain", "cross-campaign"} {
		if !wantIn(kinds, want) {
			t.Logf("kind %s not present in this fixture", want)
		}
	}
	if !kinds["cross-case"] && !kinds["cross-investigation"] {
		t.Fatalf("expected cross-case signal, got %v", kinds)
	}
	if a == nil || len(a.Factors) == 0 {
		t.Fatal("no shared-scoring factors")
	}
	for _, f := range a.Factors {
		if f.IsCap() {
			continue
		}
		if f.Category != "Correlation" || f.Confidence == "" || f.Explanation == "" {
			t.Fatalf("incomplete factor: %+v", f)
		}
	}
}

func wantIn(m map[string]bool, k string) bool { return m[k] }

func TestRelationshipsAndGraph(t *testing.T) {
	now := time.Now().UTC()
	records := []Record{rec("C1", "E1", "a.example", "h1", now), rec("C2", "E2", "b.example", "h1", now)}
	findings, _ := (Engine{}).Correlate(records, scoring.Subject{})
	rels := Relationships(findings)
	if len(rels) == 0 {
		t.Fatal("no relationships")
	}
	verbs := map[string]bool{}
	for _, r := range rels {
		verbs[r.Type] = true
		if r.From == "" || r.To == "" || len(r.Evidence) == 0 {
			t.Fatalf("incomplete relationship: %+v", r)
		}
	}
	valid := map[string]bool{}
	for _, v := range iocs.Verbs() {
		valid[v] = true
	}
	for v := range verbs {
		if !valid[v] {
			t.Fatalf("unknown verb %s", v)
		}
	}
	g := Graph(records, findings)
	if len(g.Nodes) < 4 || len(g.Edges) == 0 {
		t.Fatalf("bad graph: %d nodes %d edges", len(g.Nodes), len(g.Edges))
	}
}

func TestLargeDatasetAndConcurrency(t *testing.T) {
	var records []Record
	for i := 0; i < 600; i++ {
		records = append(records, rec(fmt.Sprintf("C%d", i%20), fmt.Sprintf("E%d", i), "shared.example", "hash", time.Now()))
	}
	start := time.Now()
	findings, _ := (Engine{}).Correlate(records, scoring.Subject{})
	if time.Since(start) > 10*time.Second {
		t.Fatal("correlation took too long")
	}
	if len(findings) == 0 {
		t.Fatal("no findings")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, a := (Engine{}).Correlate(records[:100], scoring.Subject{})
			if a == nil {
				t.Error("nil assessment")
			}
		}()
	}
	wg.Wait()
}

func BenchmarkCorrelate(b *testing.B) {
	var records []Record
	for i := 0; i < 200; i++ {
		records = append(records, rec(fmt.Sprintf("C%d", i%10), fmt.Sprintf("E%d", i), "a.example", "h", time.Now()))
	}
	e := Engine{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Correlate(records, scoring.Subject{})
	}
}
