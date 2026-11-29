package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
	"osintmap/internal/store"
)

func intelTestConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := `{"data_dir":"` + filepath.ToSlash(filepath.Join(dir, "data")) + `","reports_dir":"` +
		filepath.ToSlash(filepath.Join(dir, "reports")) + `"}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed one small, valid snapshot so offline commands have real input.
	st := store.Store{Dir: filepath.Join(dir, "data")}
	snap := &model.Snapshot{Version: model.SnapshotVersion, Tool: "osintmap test",
		Domain: "example.com", StartedAt: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 11, 18, 12, 1, 0, 0, time.UTC),
		Options:    map[string]string{},
		Sources:    []model.SourceResult{{Name: "crtsh", Count: 2, DurationMs: 5, Evidence: []string{"E0001"}}},
		Assets: []model.Asset{{Name: "example.com", Type: "apex",
			DNS: model.DNSRecords{Status: "ok", A: []string{"1.2.3.4"}}, Evidence: []string{"E0001"}}},
		Evidence: []model.Evidence{{ID: "E0001", Kind: "dns", Source: "resolver",
			Target: "example.com A/AAAA/CNAME", FetchedAt: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
			Status: "ok", SHA256: "abc"}},
		Findings: []model.Finding{{ID: "F001", Category: "dns", Asset: "example.com",
			Title: "example finding", Severity: "low", Confidence: "high", Evidence: []string{"E0001"}}},
	}
	if _, err := st.SaveScan(snap); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCfg(t *testing.T, cfg string, args ...string) (int, string, string) {
	t.Helper()
	args = append(args, "--config", cfg, "-q")
	var o, e bytesBuffer
	code := Run(args, &o, &e)
	return code, o.String(), e.String()
}

type bytesBuffer struct{ b strings.Builder }

func (b *bytesBuffer) Write(p []byte) (int, error) { return b.b.Write(p) }
func (b *bytesBuffer) String() string              { return b.b.String() }

func TestIntelHelpAndRegistration(t *testing.T) {
	code, out, _ := run("help")
	if code != 0 {
		t.Fatal("help failed")
	}
	for _, cmd := range []string{"evidence", "sources", "case", "prioritize", "replay", "compare", "coverage", "final-report"} {
		if !strings.Contains(out, cmd) {
			t.Fatalf("help missing %s", cmd)
		}
	}
}

func TestIntelEvidenceCommands(t *testing.T) {
	cfg := intelTestConfig(t)
	if code, out, err := runCfg(t, cfg, "evidence", "example.com"); code != 0 || !strings.Contains(out, "provenance records") {
		t.Fatalf("evidence show: %d %s %s", code, out, err)
	}
	export := filepath.Join(t.TempDir(), "ev.json")
	if code, _, err := runCfg(t, cfg, "evidence", "export", "example.com", export); code != 0 {
		t.Fatalf("export: %d %s", code, err)
	}
	if code, out, err := runCfg(t, cfg, "evidence", "verify", export, "--format", "json"); code != 0 || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("verify: %d %s %s", code, out, err)
	}
	if code, out, _ := runCfg(t, cfg, "evidence", "lineage", "example.com"); code != 0 || !strings.Contains(out, "roots") {
		t.Fatalf("lineage: %d %s", code, out)
	}
	if code, out, _ := runCfg(t, cfg, "evidence", "quality", "example.com", "--id", "E0001"); code != 0 || !strings.Contains(out, "overall=") {
		t.Fatalf("quality: %d %s", code, out)
	}
	if code, _, _ := runCfg(t, cfg, "evidence", "verify", filepath.Join(t.TempDir(), "missing.json")); code != 1 {
		t.Fatal("missing evidence file should exit 1")
	}
}

func TestIntelInvestigatePathsAndSources(t *testing.T) {
	cfg := intelTestConfig(t)
	if code, out, err := runCfg(t, cfg, "investigate", "paths", "example.com", "--format", "json"); code != 0 || !strings.Contains(out, `"investigation"`) {
		t.Fatalf("paths: %d %s %s", code, out, err)
	}
	// The original investigate form must still work unchanged.
	if code, out, _ := runCfg(t, cfg, "investigate", "example.com"); code != 0 || !strings.Contains(out, "RELATIONSHIPS") {
		t.Fatalf("legacy investigate broken: %d %s", code, out)
	}
	for _, sub := range []string{"reliability", "conflicts", "status"} {
		if code, out, err := runCfg(t, cfg, "sources", sub, "example.com"); code != 0 ||
			(!strings.Contains(out, "SOURCE") && !strings.Contains(out, "status=")) {
			t.Fatalf("sources %s: %d %s %s", sub, code, out, err)
		}
	}
}

func TestIntelPrioritizeReplayCoverageCompare(t *testing.T) {
	cfg := intelTestConfig(t)
	if code, out, err := runCfg(t, cfg, "prioritize", "example.com", "--format", "json"); code != 0 || !strings.Contains(out, `"scores"`) {
		t.Fatalf("prioritize: %d %s %s", code, out, err)
	}
	if code, _, err := runCfg(t, cfg, "prioritize", "example.com", "--dismiss", "REC-999", "--reason", "x"); code != 1 {
		t.Fatalf("dismiss unknown recommendation should fail: %d %s", code, err)
	}
	manifestDir := t.TempDir()
	if code, out, err := runCfg(t, cfg, "replay", "example.com", "--write", manifestDir); code != 0 || !strings.Contains(out, "REPRODUCIBLE") {
		t.Fatalf("replay: %d %s %s", code, out, err)
	}
	if _, err := os.Stat(filepath.Join(manifestDir, "manifest.json")); err != nil {
		t.Fatal("replay did not write manifest")
	}
	if code, out, err := runCfg(t, cfg, "coverage", "example.com"); code != 0 || !strings.Contains(out, "BLIND SPOTS") {
		t.Fatalf("coverage: %d %s %s", code, out, err)
	}
	// A single stored scan has no older counterpart; compare should still exit cleanly.
	if code, _, err := runCfg(t, cfg, "compare", "example.com"); code != 0 {
		t.Fatalf("compare: %d %s", code, err)
	}
}

func TestIntelCaseLifecycleCLI(t *testing.T) {
	cfg := intelTestConfig(t)
	code, out, err := runCfg(t, cfg, "case", "create", "CLI Case", "--description", "test", "--target", "domain:example.com", "--tag", "a,b")
	if code != 0 || !strings.Contains(out, "created case") {
		t.Fatalf("create: %d %s %s", code, out, err)
	}
	listCode, listOut, _ := runCfg(t, cfg, "case", "list", "--format", "json")
	if listCode != 0 {
		t.Fatal("list failed")
	}
	var cases []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(listOut), &cases); err != nil || len(cases) != 1 {
		t.Fatalf("list json: %v %s", err, listOut)
	}
	id := cases[0].ID
	if code, out, _ := runCfg(t, cfg, "case", "note", id, "analyst observation", "--type", "observation"); code != 0 || !strings.Contains(out, "N-0001") {
		t.Fatalf("note: %d %s", code, out)
	}
	if code, out, _ := runCfg(t, cfg, "case", "verify", id); code != 0 || !strings.Contains(out, "verified") {
		t.Fatalf("verify: %d %s", code, out)
	}
	bundle := filepath.Join(t.TempDir(), "case.tar.gz")
	if code, _, _ := runCfg(t, cfg, "case", "export", id, bundle); code != 0 {
		t.Fatal("export failed")
	}
	// A second config with a different data directory receives the import.
	cfgDir := filepath.Dir(cfg)
	cfg2 := filepath.Join(cfgDir, "config2.json")
	os.WriteFile(cfg2, []byte(`{"data_dir":"`+filepath.ToSlash(filepath.Join(cfgDir, "data2"))+`"}`), 0o600)
	if code, out, _ := runCfg(t, cfg2, "case", "import", bundle); code != 0 || !strings.Contains(out, "imported case") {
		t.Fatalf("import: %d %s", code, out)
	}
	if code, out, _ := runCfg(t, cfg, "case", "report", id); code != 0 || !strings.Contains(out, "UNRESOLVED QUESTIONS") {
		t.Fatalf("case report: %d %s", code, out)
	}
	if code, _, _ := runCfg(t, cfg, "case", "close", id); code != 2 {
		t.Fatal("close must require --force confirmation")
	}
	if code, _, _ := runCfg(t, cfg, "case", "close", id, "--force"); code != 0 {
		t.Fatal("close failed")
	}
	if code, _, _ := runCfg(t, cfg, "case", "archive", id); code != 2 {
		t.Fatal("archive must require --force confirmation")
	}
	if code, _, _ := runCfg(t, cfg, "case", "archive", id, "--force"); code != 0 {
		t.Fatal("archive failed")
	}
}

func TestIntelFinalReportCLI(t *testing.T) {
	cfg := intelTestConfig(t)
	code, out, err := runCfg(t, cfg, "final-report", "example.com", "--report", "txt")
	if code != 0 || !strings.Contains(out, "integrated report") {
		t.Fatalf("final-report: %d %s %s", code, out, err)
	}
	// Locate the generated folder through the configured reports directory.
	var c struct {
		ReportsDir string `json:"reports_dir"`
	}
	b, _ := os.ReadFile(cfg)
	json.Unmarshal(b, &c)
	found := false
	filepath.WalkDir(c.ReportsDir, func(p string, d os.DirEntry, e error) error {
		if e == nil && !d.IsDir() && d.Name() == "provenance.json" {
			found = true
		}
		return nil
	})
	if !found {
		t.Fatal("final-report did not write provenance.json")
	}
}
