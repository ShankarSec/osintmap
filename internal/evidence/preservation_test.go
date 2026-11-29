package evidence

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func sampleBundle(caseID string) CaseBundle {
	return CaseBundle{
		CaseID:     caseID,
		Email:      []byte("From: analyst@example.test\nSubject: test\n\nbody\n"),
		Headers:    []byte("Authentication-Results: mx.example.test; spf=fail\n"),
		Evidence:   []map[string]string{{"id": "E0001", "sha256": "abc"}},
		Analysis:   map[string]any{"score": 42, "verdict": "Suspicious"},
		IOCs:       []string{"evil[.]example"},
		Story:      map[string]string{"summary": "SPF failed."},
		ReportHTML: []byte("<html><body>report</body></html>"),
		Owner:      "analyst", User: "analyst",
		Attachments: []ArtifactRecord{{
			ID: "ATT-1", CaseID: caseID, Kind: KindAttachment,
			Path: "attachments/invoice.eml", SHA256: "deadbeef", Owner: "analyst",
		}},
	}
}

func TestPreservationLifecycle(t *testing.T) {
	dir := t.TempDir()
	m := NewManager("analyst")
	if err := m.WriteBundle(dir, sampleBundle("CASE-1")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"email.eml", "headers.txt", "evidence.json", "analysis.json", "iocs.json",
		"story.json", "report.html", "artifacts.json", "custody.json", "SHA256SUMS.txt",
	} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Fatalf("missing %s: %v", rel, err)
		}
	}
	if len(m.Registry.List()) < 9 || len(m.Chain.Events()) < 9 {
		t.Fatalf("registry/chain incomplete: %d artifacts, %d events", len(m.Registry.List()), len(m.Chain.Events()))
	}
	if res := m.Chain.Verify(); !res.Valid {
		t.Fatalf("chain invalid: %+v", res)
	}
	report, err := VerifyCase(dir)
	if err != nil || !report.Clean() || report.TrustScore != 100 {
		t.Fatalf("fresh bundle failed: %+v %v", report, err)
	}
}

func TestTamperedArtifact(t *testing.T) {
	dir := t.TempDir()
	m := NewManager("analyst")
	if err := m.WriteBundle(dir, sampleBundle("CASE-1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "analysis.json"), []byte("{\"score\":0}"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Clean() || report.Health == "healthy" || report.TrustScore >= 100 {
		t.Fatalf("tamper not detected: %+v", report)
	}
	if len(report.Modified) == 0 {
		t.Fatal("no modified file reported")
	}
}

func TestMissingEvidence(t *testing.T) {
	dir := t.TempDir()
	m := NewManager("analyst")
	if err := m.WriteBundle(dir, sampleBundle("CASE-1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "evidence.json")); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Clean() || len(report.Missing) == 0 {
		t.Fatalf("missing evidence not detected: %+v", report)
	}
}

func TestBrokenChain(t *testing.T) {
	dir := t.TempDir()
	m := NewManager("analyst")
	if err := m.WriteBundle(dir, sampleBundle("CASE-1")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "custody.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Events []CustodyEvent `json:"events"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Events) == 0 {
		t.Fatal("no events")
	}
	f.Events[1].Action = "modified_by_attacker"
	bad, _ := json.MarshalIndent(f, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "custody.json"), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Chain.Valid || len(report.ChainIssues) == 0 || report.Clean() {
		t.Fatalf("broken chain not detected: %+v", report)
	}
}

func TestCorruptedMetadata(t *testing.T) {
	dir := t.TempDir()
	m := NewManager("analyst")
	if err := m.WriteBundle(dir, sampleBundle("CASE-1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "artifacts.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyCase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Corrupted) == 0 || report.Clean() {
		t.Fatalf("corruption not detected: %+v", report)
	}
}

func TestConcurrentCustody(t *testing.T) {
	m := NewManager("analyst")
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e := m.Chain.Append(CustodyEvent{
				User: "analyst", Action: "observe",
				ArtifactID: fmt.Sprintf("A%d", i), ArtifactHash: "abc",
				CaseID: "CASE-1", Reason: "test", Operation: "concurrent",
			})
			if e.Seq == 0 || e.ChainHash == "" {
				t.Error("bad event")
			}
		}(i)
	}
	wg.Wait()
	events := m.Chain.Events()
	if len(events) != 64 || events[63].Seq != 64 {
		t.Fatalf("bad chain length: %d", len(events))
	}
	if res := m.Chain.Verify(); !res.Valid {
		t.Fatalf("concurrent chain invalid: %+v", res)
	}
}

func TestBundleExportAndReverify(t *testing.T) {
	dir := t.TempDir()
	m := NewManager("analyst")
	if err := m.WriteBundle(dir, sampleBundle("CASE-1")); err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(t.TempDir(), "custody-export.json")
	if err := ExportCustody(exportPath, m.Chain, m.Registry); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyCase(dir)
	if err != nil || !report.Clean() {
		t.Fatalf("reverify failed: %+v %v", report, err)
	}
	if err := WriteIntegrityReport(dir, report); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkVerifyCase(b *testing.B) {
	dir := b.TempDir()
	m := NewManager("analyst")
	if err := m.WriteBundle(dir, sampleBundle("CASE-1")); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = VerifyCase(dir)
	}
}
