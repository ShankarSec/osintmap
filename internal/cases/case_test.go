package cases

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var p8now = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func TestPhase8Lifecycle(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "cases")}
	c, err := NewCase("Example Investigation", "test case", p8now)
	if err != nil {
		t.Fatal(err)
	}
	c.Targets = append(c.Targets, Target{Kind: "domain", Value: "example.com"})
	c.EvidenceRefs = append(c.EvidenceRefs, "E0001")
	c.Tags = append(c.Tags, "osint", "passive")
	created, err := s.Create(c)
	if err != nil {
		t.Fatal(err)
	}
	if !caseIDRe.MatchString(created.ID) || created.Status != "open" {
		t.Fatalf("bad case: %+v", created)
	}
	got, err := s.Open(created.ID)
	if err != nil || got.Name != c.Name || len(got.EvidenceRefs) != 1 {
		t.Fatalf("open failed: %+v %v", got, err)
	}
	if _, err := s.Create(c); err == nil {
		t.Fatal("duplicate create must fail")
	}
	list, problems, err := s.List()
	if err != nil || len(list) != 1 || len(problems) != 0 {
		t.Fatalf("list failed: %d %v %v", len(list), problems, err)
	}
	if err := s.Close(created.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Open(created.ID)
	if got.Status != "closed" || got.ClosedAt.IsZero() {
		t.Fatalf("close failed: %+v", got)
	}
	if err := s.Archive(created.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Open(created.ID)
	if got.Status != "archived" {
		t.Fatal("archive failed")
	}
	if err := s.Close(created.ID); err == nil {
		t.Fatal("closing an archived case must fail")
	}
}

func TestPhase8HashAndTamper(t *testing.T) {
	c, _ := NewCase("Integrity Test", "", p8now)
	first := c.Hash()
	if first != c.Hash() {
		t.Fatal("hash not deterministic")
	}
	c.Description = "changed"
	if c.Hash() == first {
		t.Fatal("hash did not change with content")
	}
	s := Store{Dir: filepath.Join(t.TempDir(), "cases")}
	created, err := s.Create(c)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Verify(created.ID)
	if err != nil || !res.OK || !res.HashMatch {
		t.Fatalf("verify failed: %+v %v", res, err)
	}
	// Tamper with case.json on disk.
	dir, _ := s.caseDir(created.ID)
	raw, _ := os.ReadFile(filepath.Join(dir, "case.json"))
	os.WriteFile(filepath.Join(dir, "case.json"), []byte(strings.ReplaceAll(string(raw), "Integrity Test", "Tampered")), 0o600)
	if _, err := s.Open(created.ID); err == nil {
		t.Fatal("tampered case opened successfully")
	}
	res, _ = s.Verify(created.ID)
	if res.OK || res.HashMatch {
		t.Fatalf("tamper not detected: %+v", res)
	}
}

func TestPhase8NotesAreNotEvidence(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "cases")}
	c, _ := NewCase("Notes", "", p8now)
	c.EvidenceRefs = []string{"E0001"}
	created, err := s.Create(c)
	if err != nil {
		t.Fatal(err)
	}
	n1, err := s.AddNote(created.ID, Note{Type: NoteObservation, Text: "analyst saw a CNAME", Author: "alice"})
	if err != nil || n1.ID != "N-0001" {
		t.Fatalf("note 1 failed: %+v %v", n1, err)
	}
	n2, err := s.AddNote(created.ID, Note{Type: NoteQuestion, Text: "does the IP belong to the org?", LinkedEvidence: []string{"E0001"}})
	if err != nil || n2.ID != "N-0002" {
		t.Fatalf("note 2 failed: %+v %v", n2, err)
	}
	got, _ := s.Open(created.ID)
	if len(got.Notes) != 2 || got.Notes[0].Type != NoteObservation || got.Notes[1].Type != NoteQuestion {
		t.Fatalf("notes wrong: %+v", got.Notes)
	}
	if len(got.EvidenceRefs) != 1 || got.EvidenceRefs[0] != "E0001" {
		t.Fatal("notes must not modify evidence references")
	}
	if _, err := s.AddNote(created.ID, Note{Type: "bogus", Text: "x"}); err == nil {
		t.Fatal("invalid note type accepted")
	}
	if _, err := s.AddNote(created.ID, Note{Text: ""}); err == nil {
		t.Fatal("empty note accepted")
	}
}

func TestPhase8PathSafetyAndPermissions(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "cases")}
	for _, id := range []string{"../evil", "/etc/passwd", "a/b", "..", "CON", ""} {
		if _, err := s.caseDir(id); err == nil {
			t.Fatalf("unsafe ID accepted: %q", id)
		}
	}
	c, _ := NewCase("Safe Name!!!", "", p8now)
	created, err := s.Create(c)
	if err != nil || strings.Contains(created.ID, "!") {
		t.Fatalf("unsafe name: %+v %v", created, err)
	}
	dir, _ := s.caseDir(created.ID)
	info, _ := os.Stat(dir)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("unsafe dir mode %v", info.Mode().Perm())
	}
	for _, f := range []string{"case.json", "manifest.json"} {
		fi, _ := os.Stat(filepath.Join(dir, f))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("unsafe file mode %v for %s", fi.Mode().Perm(), f)
		}
	}
	// Symlinked case directory must be refused.
	outside := t.TempDir()
	link := filepath.Join(s.Dir, "linked-case")
	os.MkdirAll(s.Dir, 0o700)
	os.Symlink(outside, link)
	if _, err := s.Open("linked-case"); err == nil {
		t.Fatal("symlinked case directory was opened")
	}
}

func TestPhase8ExportImportAndHostileBundles(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "cases")}
	c, _ := NewCase("Bundle Case", "roundtrip", p8now)
	c.EvidenceRefs = []string{"E0001", "E0002"}
	c.Findings = []FindingRef{{ID: "F-001", Title: "test finding", Confidence: "high", Evidence: []string{"E0001"}}}
	created, err := s.Create(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "case.tar.gz")
	if err := s.Export(created.ID, path); err != nil {
		t.Fatal(err)
	}
	importStore := Store{Dir: filepath.Join(t.TempDir(), "imported-cases")}
	imported, err := importStore.Import(path)
	if err != nil || imported.Name != c.Name || len(imported.EvidenceRefs) != 2 {
		t.Fatalf("import failed: %+v %v", imported, err)
	}
	// Corrupted bundle.
	bad := filepath.Join(t.TempDir(), "bad.tar.gz")
	os.WriteFile(bad, []byte("not gzip"), 0o600)
	if _, err := s.Import(bad); err == nil {
		t.Fatal("corrupt bundle accepted")
	}
	// Bundle with a traversal entry and a symlink must be refused.
	for _, tc := range []struct {
		name     string
		typeflag byte
	}{
		{"../../etc/passwd", tar.TypeReg},
		{"case.json", tar.TypeSymlink},
		{"extra.txt", tar.TypeReg},
	} {
		bundle := makeBundle(t, tc.name, tc.typeflag)
		p := filepath.Join(t.TempDir(), "hostile.tar.gz")
		os.WriteFile(p, bundle, 0o600)
		if _, err := s.Import(p); err == nil {
			t.Fatalf("hostile bundle accepted: %s", tc.name)
		}
	}
}

func makeBundle(t *testing.T, name string, flag byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: 0, Typeflag: flag}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPhase8ReportSections(t *testing.T) {
	c, _ := NewCase("Report Case", "", p8now)
	c.Targets = []Target{{Kind: "domain", Value: "example.com"}}
	c.Findings = []FindingRef{{ID: "F-001", Title: "finding", Asset: "example.com", Confidence: "high"}}
	c.Relationships = []RelationshipRef{{ID: "R-001", Source: "domain:a", Dest: "ip:1", Type: "resolves"}}
	c.SourceStatus = []SourceStatus{{Name: "dns", Status: "ok"}}
	c.Notes = []Note{
		{ID: "N-0001", Type: NoteQuestion, Text: "unresolved?", CreatedAt: p8now},
		{ID: "N-0002", Type: NoteHypothesis, Text: "possible source conflict", CreatedAt: p8now.Add(time.Hour)},
	}
	r := BuildReport(c, NewManifest(c, p8now))
	text := RenderTXT(r)
	for _, section := range []string{"EXECUTIVE SUMMARY", "INVESTIGATION SCOPE", "TIMELINE", "FINDINGS",
		"EVIDENCE REFERENCES", "RELATIONSHIPS", "SOURCE RELIABILITY", "CONFLICTS", "LIMITATIONS",
		"UNRESOLVED QUESTIONS", "INTEGRITY MANIFEST", "VERIFIED"} {
		if !strings.Contains(text, section) {
			t.Fatalf("missing report section %s", section)
		}
	}
	b, err := r.JSON()
	if err != nil || !strings.Contains(string(b), `"case"`) {
		t.Fatal("JSON report failed")
	}
}

func TestPhase8LargeCaseAndValidation(t *testing.T) {
	c, _ := NewCase("Large", "", p8now)
	for i := 0; i < 500; i++ {
		c.EvidenceRefs = append(c.EvidenceRefs, "E"+itoa(i))
		c.Findings = append(c.Findings, FindingRef{ID: "F-" + itoa(i), Title: "f"})
	}
	res := Verify(c, NewManifest(c, p8now))
	if !res.OK {
		t.Fatalf("large case failed verification: %+v", res)
	}
	c.EvidenceRefs[0] = "../outside"
	if res := Verify(c, NewManifest(c, p8now)); res.OK {
		t.Fatal("unsafe evidence reference accepted")
	}
	if _, err := NewCase("", "", p8now); err == nil {
		t.Fatal("empty name accepted")
	}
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
