package repro

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"osintmap/internal/config"
	"osintmap/internal/model"
)

var p10now = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func sampleSnapshot() *model.Snapshot {
	return &model.Snapshot{
		Version: model.SnapshotVersion, Tool: "osintmap test", Domain: "example.com",
		StartedAt: p10now, FinishedAt: p10now.Add(time.Minute),
		Options: map[string]string{"probe": "false", "workers": "20"},
		Sources: []model.SourceResult{
			{Name: "crtsh", Count: 3, DurationMs: 100, Evidence: []string{"E0001"}},
			{Name: "certspotter", Error: "HTTP 503"},
		},
		Evidence: []model.Evidence{
			{ID: "E0002", SHA256: Hash2("b"), FetchedAt: p10now},
			{ID: "E0001", SHA256: Hash2("a"), FetchedAt: p10now},
		},
		Findings: []model.Finding{{ID: "F1", Category: "dns", Asset: "example.com", Title: "finding"}},
	}
}

func Hash2(s string) string { return hashBytes([]byte(s)) }

func testOptions() BuildOptions {
	cfg := config.Default()
	cfg.APIKeys = map[string]string{"hibp": "super-secret-value", "other": "another-secret"}
	return BuildOptions{ScanID: "20261118T120000Z", Config: cfg,
		GoVersion: "go1.26", OS: "linux", Arch: "amd64", Now: func() time.Time { return p10now }}
}

func TestPhase10BuildAndDeterminism(t *testing.T) {
	snap := sampleSnapshot()
	a, err := Build(snap, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Build(snap, testOptions())
	if a.ComputeHash() != b.ComputeHash() || a.IntegrityHash != b.IntegrityHash {
		t.Fatal("manifest hash not deterministic")
	}
	if !a.VerifyIntegrity() {
		t.Fatal("manifest failed integrity")
	}
	if a.EvidenceRefs[0].ID != "E0001" || a.Target != "example.com" {
		t.Fatalf("bad manifest: %+v", a)
	}
	if len(a.SourceStatus) != 2 || a.SourceStatus[0].Status != "failed" {
		t.Fatalf("source status wrong: %+v", a.SourceStatus)
	}
}

func TestPhase10RedactionNoSecrets(t *testing.T) {
	cfg := config.Default()
	cfg.APIKeys = map[string]string{"hibp": "DO_NOT_LEAK_ME", "token": "ALSO_SECRET"}
	red := Redact(cfg)
	b := []byte(strings.Join(mapValues(red), "\n"))
	if strings.Contains(string(b), "DO_NOT_LEAK_ME") || strings.Contains(string(b), "ALSO_SECRET") {
		t.Fatal("secret leaked into manifest snapshot")
	}
	if !strings.Contains(red["api_keys_present"], "hibp") || !strings.Contains(red["api_keys_present"], "token") {
		t.Fatal("key presence not recorded")
	}
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestPhase10Verify(t *testing.T) {
	snap := sampleSnapshot()
	m, _ := Build(snap, testOptions())
	refs := m.EvidenceRefs
	v := Verify(m, refs, testOptions().Config)
	if !v.OK {
		t.Fatalf("verify failed: %+v", v)
	}
	// Missing evidence.
	missing := Verify(m, refs[:1], testOptions().Config)
	if missing.OK || len(missing.Problems) == 0 {
		t.Fatal("missing evidence not detected")
	}
	// Modified evidence.
	mod := append([]EvidenceRef{}, refs...)
	mod[0].Hash = "tampered"
	if Verify(m, mod, testOptions().Config).OK {
		t.Fatal("modified evidence not detected")
	}
	// Config difference.
	cfg := config.Default()
	cfg.Workers = 99
	if Verify(m, refs, cfg).OK {
		t.Fatal("config difference not detected")
	}
	// Unsupported version.
	bad := m
	bad.Version = 99
	if Verify(bad, refs, testOptions().Config).OK {
		t.Fatal("unsupported version not detected")
	}
	// Corrupt integrity hash.
	bad = m
	bad.IntegrityHash = "wrong"
	if !strings.Contains(strings.Join(verifyProblems(Verify(bad, refs, testOptions().Config)), " "), "integrity") {
		t.Fatal("integrity mismatch not reported")
	}
}

func verifyProblems(v Verification) []string { return v.Problems }

func TestPhase10Modes(t *testing.T) {
	replay := DescribeMode(ModeReplay)
	if !strings.Contains(replay.NotReproducible, "no network") {
		t.Fatal("replay mode misleading")
	}
	live := DescribeMode(ModeLive)
	if !strings.Contains(strings.ToLower(live.Explanation), "not an exact replay") ||
		!strings.Contains(strings.ToLower(live.NotReproducible), "change") {
		t.Fatal("live mode must not claim exact replay")
	}
	if DescribeMode("bogus").Explanation == "" {
		t.Fatal("unknown mode not described")
	}
}

func TestPhase10Comparison(t *testing.T) {
	snap := sampleSnapshot()
	a, _ := Build(snap, testOptions())
	b, _ := Build(snap, testOptions())
	c := Compare(a, b, snap.Findings, snap.Findings)
	if !c.Reproducible || len(c.Differences) != 0 {
		t.Fatalf("identical investigations should be reproducible: %+v", c)
	}
	// Analysis version change is a legitimate expected difference.
	b.AnalysisVersion = "2.0"
	c = Compare(a, b, snap.Findings, snap.Findings)
	if c.Reproducible || len(c.Differences) == 0 {
		t.Fatal("analysis version change not reported")
	}
	// Source unavailability must be a note, not a fake data change.
	b = a
	b.SourceStatus = append([]SourceState{}, a.SourceStatus...)
	b.SourceStatus[0].Status = "unavailable"
	c = Compare(a, b, snap.Findings, snap.Findings)
	if !c.AvailableOnly || len(c.Notes) == 0 || len(c.Differences) != 0 {
		t.Fatalf("provider unavailability mishandled: %+v", c)
	}
	// Finding change.
	c = Compare(a, a, snap.Findings, nil)
	found := false
	for _, d := range c.Differences {
		if d.Kind == "findings" {
			found = true
		}
	}
	if !found {
		t.Fatal("finding difference not reported")
	}
}

func TestPhase10WriteLoadCorruption(t *testing.T) {
	m, _ := Build(sampleSnapshot(), testOptions())
	dir := t.TempDir()
	if err := Write(dir, m); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(filepath.Join(dir, "manifest.json"))
	if err != nil || !loaded.VerifyIntegrity() {
		t.Fatalf("load failed: %+v %v", loaded, err)
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("not json"), 0o600)
	if _, err := Load(bad); err == nil {
		t.Fatal("corrupt manifest accepted")
	}
	// Windows does not expose Unix permission bits; mode assertions are POSIX-only.
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(filepath.Join(dir, "manifest.json"))
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("unsafe manifest permissions %v", info.Mode().Perm())
		}
	}
}

func TestPhase10NilSnapshotAndLarge(t *testing.T) {
	if _, err := Build(nil, testOptions()); err == nil {
		t.Fatal("nil snapshot accepted")
	}
	snap := sampleSnapshot()
	for i := 0; i < 3000; i++ {
		snap.Evidence = append(snap.Evidence, model.Evidence{ID: "E" + itoa(i+10), SHA256: "h" + itoa(i)})
	}
	m, _ := Build(snap, testOptions())
	if !m.VerifyIntegrity() || len(m.EvidenceRefs) != 3002 {
		t.Fatalf("large manifest failed: %d", len(m.EvidenceRefs))
	}
}
