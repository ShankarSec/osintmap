package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
	"osintmap/internal/store"
)

func writeCfg(t *testing.T, dir string, extra map[string]any) string {
	cfg := map[string]any{"data_dir": filepath.Join(dir, "data"), "reports_dir": filepath.Join(dir, "reports"), "cache_ttl_minutes": 0, "rate_limit_ms": 0}
	for k, v := range extra {
		cfg[k] = v
	}
	b, _ := json.Marshal(cfg)
	p := filepath.Join(dir, "cfg.json")
	os.WriteFile(p, b, 0o644)
	return p
}

func TestEmailCommandBatch(t *testing.T) {
	dir := t.TempDir()
	cfg := writeCfg(t, dir, nil)
	in := "../../testdata/emails"
	code, out, errs := run("email", in, "--config", cfg, "--workers", "8", "--min-score", "60", "--no-dkim-dns", "-q")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	runs, _ := filepath.Glob(filepath.Join(dir, "reports", "emails", "*"))
	if len(runs) != 1 {
		t.Fatalf("expected one output folder, got %v", runs)
	}
	for _, f := range []string{"summary.txt", "summary.html", "summary.pdf", "iocs.csv", "campaigns.json", "SHA256SUMS.txt"} {
		if _, err := os.Stat(filepath.Join(runs[0], f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	// min-score 60 hides the clean mail's detail page but keeps phishing ones
	details, _ := filepath.Glob(filepath.Join(runs[0], "emails", "*.html"))
	if len(details) != 2 {
		t.Fatalf("min-score filter: %d detail pages", len(details))
	}
	if c, _, _ := run("verify", runs[0], "-q"); c != 0 {
		t.Fatal("verify failed on fresh email bundle")
	}
	// bad inputs
	if c, _, _ := run("email", filepath.Join(dir, "nothing"), "--config", cfg); c == 0 {
		t.Fatal("missing path accepted")
	}
	if c, _, _ := run("email", in, "--config", cfg, "--min-score", "500"); c != 2 {
		t.Fatal("bad min-score accepted")
	}
	// single file
	if c, _, e := run("email", filepath.Join(in, "phish-paypal-1.eml"), "--config", cfg, "--no-dkim-dns", "-q"); c != 0 {
		t.Fatalf("%s", e)
	}
}

func seedScan(t *testing.T, dir string) {
	st := store.Store{Dir: filepath.Join(dir, "data")}
	snap := &model.Snapshot{Version: 1, Domain: "example.com", Tool: "old", StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now(),
		Options: map[string]string{}, Apex: model.Apex{DMARC: "v=DMARC1; p=none; rua=mailto:dmarc@example.com"},
		Assets:   []model.Asset{{Name: "example.com", Type: "apex", Alive: true}, {Name: "mail.example.com", Alive: true}},
		Evidence: []model.Evidence{{ID: "E0001", Kind: "dns", Source: "dns", Target: "example.com", Status: "ok", SHA256: strings.Repeat("a", 64)}}}
	if _, err := st.SaveScan(snap); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(st.Dir, store.SchemaFile)) // a Stage 1-5 data directory has no marker
}

func TestLeaksCommandOfflineLocalProvider(t *testing.T) {
	dir := t.TempDir()
	seedScan(t, dir)
	list, _ := filepath.Abs("../../testdata/leaks/breach-list.txt")
	cfg := writeCfg(t, dir, map[string]any{"leaks_file": list, "leak_providers": []string{"local", "hibp"}})
	code, out, errs := run("leaks", "example.com", "--config", cfg, "--no-cache", "-q")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	folders, _ := filepath.Glob(filepath.Join(dir, "reports", "example.com", "*-leaks"))
	if len(folders) != 1 {
		t.Fatalf("%v", folders)
	}
	for _, f := range []string{"report.txt", "report.html", "report.pdf", "evidence.json", "SHA256SUMS.txt"} {
		if _, err := os.Stat(filepath.Join(folders[0], f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	var ev []model.Evidence
	b, _ := os.ReadFile(filepath.Join(folders[0], "evidence.json"))
	json.Unmarshal(b, &ev)
	kinds := map[string]int{}
	ids := map[string]bool{}
	for _, e := range ev {
		kinds[e.Kind]++
		if ids[e.ID] {
			t.Fatalf("duplicate evidence id %s", e.ID)
		}
		ids[e.ID] = true
	}
	if kinds["leak-match"] == 0 || kinds["file"] == 0 || kinds["dns"] != 1 {
		t.Fatalf("evidence kinds: %v", kinds)
	}
	txt, _ := os.ReadFile(filepath.Join(folders[0], "report.txt"))
	if strings.Contains(string(txt), "alice@example.com") || strings.Contains(string(txt), "Winter2024") || !strings.Contains(string(txt), "RISK SCORE") {
		t.Fatalf("report content wrong:\n%s", txt)
	}
	if r, err := evidence.Verify(folders[0]); err != nil || !r.Clean() {
		t.Fatalf("%v %+v", err, r)
	}
	// the stored scan was upgraded and enriched in place; a second run keeps one set of leak findings
	if c, _, _ := run("leaks", "example.com", "--config", cfg, "--no-cache", "-q"); c != 0 {
		t.Fatal("second run failed")
	}
	st := store.Store{Dir: filepath.Join(dir, "data")}
	es, _ := st.List("example.com", store.KindScan)
	snap, _ := st.LoadScan(es[len(es)-1])
	n := 0
	for _, f := range snap.Findings {
		if f.Category == "leaks" {
			n++
		}
	}
	if len(es) != 1 || snap.Version != model.SnapshotVersion || n != len(snap.Leaks.Matches) {
		t.Fatalf("scans=%d version=%d leakFindings=%d matches=%d", len(es), snap.Version, n, len(snap.Leaks.Matches))
	}
	// unknown provider / missing scan
	if c, _, _ := run("leaks", "example.com", "--config", cfg, "--providers", "bogus"); c != 2 {
		t.Fatal("bogus provider accepted")
	}
	if c, _, _ := run("leaks", "nothere.test", "--config", cfg); c == 0 {
		t.Fatal("missing scan accepted")
	}
}

func TestMigrationRunsOnOpen(t *testing.T) {
	dir := t.TempDir()
	seedScan(t, dir) // version-1 snapshot, no marker
	cfg := writeCfg(t, dir, nil)
	if c, o, _ := run("history", "example.com", "--config", cfg); c != 0 || !strings.Contains(o, "1 scans") {
		t.Fatalf("history after migration: %d %s", c, o)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", store.SchemaFile)); err != nil {
		t.Fatal("schema marker missing")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "data", "backup-schema-v0", "snapshots", "example.com", "*"))
	if len(matches) != 1 {
		t.Fatalf("backup missing: %v", matches)
	}
}

func TestReportPDFFormatAndAll(t *testing.T) {
	dir := t.TempDir()
	seedScan(t, dir)
	cfg := writeCfg(t, dir, nil)
	if c, _, e := run("report", "example.com", "--format", "txt,html,pdf", "--config", cfg, "-q"); c != 0 {
		t.Fatalf("%s", e)
	}
	if c, _, e := run("report", "example.com", "--report", "all", "--config", cfg, "-q"); c != 0 {
		t.Fatalf("%s", e)
	}
	pdfs, _ := filepath.Glob(filepath.Join(dir, "reports", "example.com", "*", "report.pdf"))
	if len(pdfs) != 2 {
		t.Fatalf("pdfs: %v", pdfs)
	}
	for _, p := range pdfs {
		b, _ := os.ReadFile(p)
		if !strings.HasPrefix(string(b), "%PDF-") {
			t.Fatal("not a pdf")
		}
	}
}

func TestUIRejectsBadPortAndHelp(t *testing.T) {
	if c, _, _ := run("ui", "--port", "99999"); c != 2 {
		t.Fatal("bad port accepted")
	}
	if c, o, _ := run("help"); c != 0 || !strings.Contains(o, "osintmap ui") || !strings.Contains(o, "osintmap email") {
		t.Fatal("help lacks new commands")
	}
	_ = fmt.Sprint
}
