package cli

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
	"osintmap/internal/store"
)

func seedTrend(t *testing.T) (cfgPath string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath = filepath.Join(dir, "o.json")
	b, _ := json.Marshal(map[string]any{"data_dir": filepath.Join(dir, "data")})
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st := store.Store{Dir: filepath.Join(dir, "data")}
	base := time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)
	mk := func(i int, hosts int, failed bool) {
		s := &model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com", StartedAt: base.Add(time.Duration(i) * 24 * time.Hour),
			Risk: &model.RiskReport{Overall: 10 * (i + 1), Level: "low"}}
		for h := 0; h < hosts; h++ {
			s.Assets = append(s.Assets, model.Asset{Name: string(rune('a'+h)) + ".example.com", Alive: h%2 == 0})
		}
		s.Sources = []model.SourceResult{{Name: "crtsh"}}
		if failed {
			s.Sources[0].Error = "boom"
		}
		s.Findings = []model.Finding{{Severity: "high", Category: "x", Title: "t"}}
		if _, err := st.SaveScan(s); err != nil {
			t.Fatal(err)
		}
	}
	mk(0, 2, false)
	mk(1, 4, false)
	mk(2, 4, true)
	return cfgPath
}

func TestTrendTableNewestFirstWithChanges(t *testing.T) {
	cfg := seedTrend(t)
	c, out, errs := run("trend", "example.com", "--config", cfg)
	if c != 0 {
		t.Fatalf("%d %s", c, errs)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "DATE") {
		t.Fatalf("%q", out)
	}
	if !strings.Contains(lines[1], "30") || !strings.Contains(lines[1], "incomplete collection") { // newest: risk 30, failed source
		t.Errorf("newest row: %q", lines[1])
	}
	oldest := strings.Fields(lines[3])
	if oldest[8] != "-" { // CHANGES for the oldest scan
		t.Errorf("oldest scan has nothing to compare with: %q", lines[3])
	}
}

func TestTrendCSV(t *testing.T) {
	cfg := seedTrend(t)
	c, out, errs := run("trend", "example.com", "--csv", "--config", cfg)
	if c != 0 {
		t.Fatalf("%d %s", c, errs)
	}
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(recs) != 4 || recs[0][0] != "date" || recs[1][2] != "10" || recs[3][9] != "true" {
		t.Fatalf("%v %v", err, recs)
	}
}

func TestTrendNoScansAndBadDomain(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "o.json")
	os.WriteFile(cfg, []byte(`{"data_dir":"`+filepath.ToSlash(filepath.Join(dir, "d"))+`"}`), 0o600)
	if c, _, e := run("trend", "example.com", "--config", cfg); c != 3 || !strings.Contains(e, "no stored scans") {
		t.Fatalf("%d %s", c, e)
	}
	if c, _, _ := run("trend", "not a domain!", "--config", cfg); c != 2 {
		t.Fatal("bad domain must exit 2")
	}
}
