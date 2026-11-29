package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
)

var pbase = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func sampleEvidence() []model.Evidence {
	return []model.Evidence{
		{ID: "E0001", Kind: "dns", Source: "resolver-a", Target: "example.com A/AAAA/CNAME",
			FetchedAt: pbase, Status: "ok", SHA256: HashString("dns-a")},
		{ID: "E0002", Kind: "dns", Source: "resolver-b", Target: "example.com A/AAAA/CNAME",
			FetchedAt: pbase.Add(time.Minute), Status: "ok", SHA256: HashString("dns-b")},
		{ID: "E0003", Kind: "rdap", Source: "rdap", Target: "example.com",
			FetchedAt: pbase, Status: "error", SHA256: ""},
	}
}

func TestPhase5FromEvidenceAndIntegrity(t *testing.T) {
	for _, e := range sampleEvidence() {
		p := FromEvidence(e)
		if p.Version != ProvenanceVersion || p.ID != e.ID || p.Class != ClassRaw {
			t.Fatalf("bad provenance: %+v", p)
		}
		if !p.VerifyIntegrity() {
			t.Fatalf("fresh record must verify: %s", p.ID)
		}
		if p.ContentHash != e.SHA256 {
			t.Fatalf("content hash lost: %s", p.ID)
		}
		if p.Status != StatusCollected && p.Status != StatusFailed {
			t.Fatalf("unexpected status %s", p.Status)
		}
	}
	failed := FromEvidence(sampleEvidence()[2])
	if failed.Status != StatusFailed {
		t.Fatalf("RDAP error must be failed, got %s", failed.Status)
	}
}

// TestHTTPStatusIsNotCountedAsCollected guards the source-status fix: the HTTP
// collector stores numeric codes as evidence status, and 4xx/5xx must not be
// presented as successfully collected.
func TestHTTPStatusIsNotCountedAsCollected(t *testing.T) {
	cases := []struct {
		status string
		want   CollectionStatus
	}{
		{"404", StatusFailed},
		{"500", StatusFailed},
		{"429", StatusUnavailable},
		{"ok", StatusCollected},
	}
	for _, tc := range cases {
		p := FromEvidence(model.Evidence{ID: "E1", Kind: "http", Status: tc.status, SHA256: HashString("x")})
		if p.Status != tc.want {
			t.Fatalf("status %q mapped to %q, want %q", tc.status, p.Status, tc.want)
		}
	}
}

func TestPhase5DeterministicHashing(t *testing.T) {
	a := FromEvidence(sampleEvidence()[0])
	b := FromEvidence(sampleEvidence()[0])
	if a.ComputeHash() != b.ComputeHash() {
		t.Fatal("hash is not deterministic")
	}
	// A different value must change the hash.
	c := a
	c.NormalizedValue = "other.example.com"
	if a.ComputeHash() == c.ComputeHash() {
		t.Fatal("different content produced the same hash")
	}
	// Changing metadata must also change the hash (it is part of the core).
	d := a
	d.Metadata = map[string]string{"note": "x"}
	if a.ComputeHash() == d.ComputeHash() {
		t.Fatal("metadata change did not change hash")
	}
}

func TestPhase5TamperingDetected(t *testing.T) {
	p := FromEvidence(sampleEvidence()[0])
	tampered := p
	tampered.SourceName = "attacker"
	if tampered.VerifyIntegrity() {
		t.Fatal("tampered record verified")
	}
	if !p.VerifyIntegrity() {
		t.Fatal("original record failed verification")
	}
}

func TestPhase5DeriveAndLineage(t *testing.T) {
	raw := FromEvidence(sampleEvidence()[0])
	norm := Derive(raw, DeriveSpec{ID: "P0001", Class: ClassNormalized,
		Category: "dns", OriginalValue: raw.OriginalValue, NormalizedValue: "example.com",
		At: pbase.Add(time.Second), Transformation: Transformation{Kind: "normalize", Description: "lowercase"}})
	finding := Derive(norm, DeriveSpec{ID: "F0001", Class: ClassFinding,
		Category: "infrastructure", Subject: "example.com", Confidence: "high",
		Transformation: Transformation{Kind: "infer", Description: "DNS observation supports finding"}})
	items := []Provenance{raw, norm, finding}
	lin := BuildLineage(items)
	if len(lin.Nodes) != 3 || len(lin.Edges) != 2 || len(lin.Roots) != 1 {
		t.Fatalf("bad lineage: %+v", lin)
	}
	if lin.Roots[0] != raw.ID {
		t.Fatalf("wrong root %q", lin.Roots[0])
	}
	if len(lin.MissingParents) != 0 || len(lin.Cycles) != 0 {
		t.Fatalf("unexpected problems: %+v", lin)
	}
	if got := lin.Ancestors(finding.ID); len(got) != 2 || !containsStr(got, norm.ID) || !containsStr(got, raw.ID) {
		t.Fatalf("ancestors %v", got)
	}
	if got := lin.Descendants(raw.ID); len(got) != 2 || !containsStr(got, finding.ID) || !containsStr(got, norm.ID) {
		t.Fatalf("descendants %v", got)
	}
	if len(finding.Transformations) != 2 || finding.Transformations[0].Step != 1 || finding.Transformations[1].Step != 2 {
		t.Fatalf("transformation history not carried: %+v", finding.Transformations)
	}
	if !finding.VerifyIntegrity() {
		t.Fatal("derived record failed integrity")
	}
}

func TestPhase5LineageCyclesAndMissing(t *testing.T) {
	a := FromEvidence(sampleEvidence()[0])
	b := a
	b.ID = "E0002"
	b.ParentIDs = []string{"F0001"}
	c := a
	c.ID = "F0001"
	c.ParentIDs = []string{"E0002"}
	d := a
	d.ID = "E0003"
	d.ParentIDs = []string{"NOT-THERE", "NOT-THERE"}
	lin := BuildLineage([]Provenance{b, c, d, a})
	if len(lin.Cycles) == 0 {
		t.Fatal("cycle not detected")
	}
	if len(lin.MissingParents) != 1 || !strings.Contains(lin.MissingParents[0], "NOT-THERE") {
		t.Fatalf("missing parent not reported: %v", lin.MissingParents)
	}
	// A cycle must not hang traversal.
	if len(lin.Ancestors("F0001")) == 0 {
		t.Fatal("ancestors should terminate with results")
	}
}

func TestPhase5DuplicateEvidence(t *testing.T) {
	p := FromEvidence(sampleEvidence()[0])
	lin := BuildLineage([]Provenance{p, p})
	if len(lin.Duplicates) != 1 || lin.Duplicates[0] != p.ID {
		t.Fatalf("duplicate not reported: %v", lin.Duplicates)
	}
}

func TestPhase5ManifestVerifyAndTamper(t *testing.T) {
	items := []Provenance{FromEvidence(sampleEvidence()[0]), FromEvidence(sampleEvidence()[1])}
	m := BuildManifest(items, pbase)
	if !m.VerifyIntegrity() || m.Count != 2 {
		t.Fatal("manifest should be valid")
	}
	res := m.Verify(items)
	if !res.Clean() {
		t.Fatalf("clean manifest: %+v", res)
	}
	// Tamper with one record's source after the manifest was built.
	bad := append([]Provenance{}, items...)
	bad[0].SourceName = "modified"
	res = m.Verify(bad)
	if res.Clean() || len(res.Modified) != 1 || res.Modified[0] != items[0].ID {
		t.Fatalf("tamper not detected: %+v", res)
	}
	// Missing record.
	res = m.Verify(items[:1])
	if res.Clean() || len(res.Missing) != 1 {
		t.Fatalf("missing not detected: %+v", res)
	}
	// Extra record.
	extra := FromEvidence(sampleEvidence()[2])
	res = m.Verify(append(append([]Provenance{}, items...), extra))
	if res.Clean() || len(res.Extra) != 1 {
		t.Fatalf("extra not detected: %+v", res)
	}
	// Corrupt manifest hash.
	corrupt := m
	corrupt.Hash = HashString("wrong")
	res = corrupt.Verify(items)
	if !res.HashMismatch || res.Clean() {
		t.Fatalf("manifest hash mismatch not detected: %+v", res)
	}
	// Invalid parent reference.
	withParent := items[1]
	withParent.ParentIDs = []string{"GHOST"}
	res = BuildManifest([]Provenance{items[0], withParent}, pbase).Verify([]Provenance{items[0], withParent})
	if res.Clean() {
		// A manifest rebuilt from a dangling parent has a consistent hash, but
		// lineage still reports the missing parent. Verify() checks references
		// against the manifest, which is internally consistent here.
		lin := BuildLineage([]Provenance{items[0], withParent})
		if len(lin.MissingParents) != 1 {
			t.Fatal("dangling parent not reported by lineage")
		}
	}
}

func TestPhase5ExportImportAndCorruption(t *testing.T) {
	raw := FromEvidence(sampleEvidence()[0])
	derived := Derive(raw, DeriveSpec{ID: "F-0001", Class: ClassFinding, Category: "headers",
		Subject: "example.com", Confidence: "high", FindingIDs: []string{"FIND-1"},
		Transformation: Transformation{Kind: "infer", Description: "finding from evidence"}})
	items := []Provenance{raw, FromEvidence(sampleEvidence()[1]), derived}
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "evidence.json")
	if err := Export(path, items, pbase); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("unsafe permissions %v", info.Mode().Perm())
	}
	got, man, err := Import(path)
	if err != nil || len(got) != 3 || !man.VerifyIntegrity() {
		t.Fatalf("import failed: %v %+v", err, man)
	}
	// Deterministic export bytes.
	path2 := filepath.Join(dir, "evidence2.json")
	if err := Export(path2, items, pbase); err != nil {
		t.Fatal(err)
	}
	b1, _ := os.ReadFile(path)
	b2, _ := os.ReadFile(path2)
	if string(b1) != string(b2) {
		t.Fatal("export is not deterministic")
	}
	// Corrupted file.
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("{not json"), 0o600)
	if _, _, err := Import(bad); err == nil {
		t.Fatal("corrupt import accepted")
	}
	// Tampered export.
	tampered := filepath.Join(dir, "tampered.json")
	os.WriteFile(tampered, []byte(strings.ReplaceAll(string(b1), "resolver-a", "attacker")), 0o600)
	if _, _, err := Import(tampered); err == nil {
		t.Fatal("tampered export accepted")
	}
}

func TestPhase5QualityAndConflicts(t *testing.T) {
	a := FromEvidence(sampleEvidence()[0])
	b := FromEvidence(sampleEvidence()[1])
	items := []Provenance{a, b}
	q := EvaluateQuality(items, a, pbase.Add(time.Hour))
	if q.Overall <= 0 || q.Overall > 1 || len(q.Dimensions) != 8 {
		t.Fatalf("bad quality: %+v", q)
	}
	for _, d := range q.Dimensions {
		if d.Reason == "" || d.Weight <= 0 {
			t.Fatalf("dimension without explanation: %+v", d)
		}
	}
	if q.IndependentSources != 1 {
		t.Fatalf("expected one independent source, got %d", q.IndependentSources)
	}
	// Two copies from the same source must not become independent corroboration.
	c := a
	c.ID = "E0004"
	q = EvaluateQuality([]Provenance{a, c}, a, pbase)
	if q.IndependentSources != 0 {
		t.Fatalf("duplicate source counted as independent: %d", q.IndependentSources)
	}
	// Conflict: same subject/category, different values from different sources.
	b2 := b
	b2.NormalizedValue = "different.example.com"
	conflicts := DetectConflicts([]Provenance{a, b2})
	if len(conflicts) != 1 || len(conflicts[0].Values) != 2 {
		t.Fatalf("conflict not detected: %+v", conflicts)
	}
	q = EvaluateQuality([]Provenance{a, b2}, a, pbase)
	if q.ConflictCount != 1 || q.Overall >= 1 {
		t.Fatalf("conflict must lower quality: %+v", q)
	}
}

func TestPhase5InvalidAndEmptyInputs(t *testing.T) {
	if len(DetectConflicts(nil)) != 0 {
		t.Fatal("nil conflicts should be empty")
	}
	lin := BuildLineage(nil)
	if len(lin.Nodes) != 0 || len(lin.Edges) != 0 {
		t.Fatal("empty lineage should be empty")
	}
	empty := Provenance{}
	if empty.VerifyIntegrity() {
		t.Fatal("empty record must not verify")
	}
	q := EvaluateQuality(nil, empty, time.Time{})
	if q.Overall < 0 || q.Overall > 1 {
		t.Fatalf("bad empty quality %+v", q)
	}
	m := BuildManifest(nil, time.Time{})
	if !m.VerifyIntegrity() || !m.Verify(nil).Clean() {
		t.Fatal("empty manifest should be valid")
	}
}

func TestPhase5LargeCollection(t *testing.T) {
	items := make([]Provenance, 0, 2000)
	for i := 0; i < 2000; i++ {
		e := model.Evidence{ID: "E" + itoa(i+1), Kind: "dns", Source: "resolver",
			Target: "example.com A/AAAA/CNAME", FetchedAt: pbase, Status: "ok", SHA256: HashString(itoa(i))}
		items = append(items, FromEvidence(e))
	}
	lin := BuildLineage(items)
	if len(lin.Nodes) != 2000 || len(lin.Cycles) != 0 {
		t.Fatalf("large lineage failed: %d nodes", len(lin.Nodes))
	}
	m := BuildManifest(items, pbase)
	if !m.Verify(items).Clean() {
		t.Fatal("large manifest failed")
	}
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestPhase5WithQualityAndSummary(t *testing.T) {
	items := []Provenance{FromEvidence(sampleEvidence()[0])}
	enriched := items[0].WithQuality(items, pbase)
	if enriched.Quality == nil {
		t.Fatal("quality not attached")
	}
	if enriched.VerifyIntegrity() == false {
		t.Fatal("attaching quality must not break integrity of the core")
	}
	sum := Summarize(items)
	if !strings.Contains(sum, "records=1") || !strings.Contains(sum, "resolver-a") {
		t.Fatalf("summary %q", sum)
	}
}
