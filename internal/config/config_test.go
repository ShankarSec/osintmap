package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte(`{"workers": 5, "dns_server": "1.1.1.1"}`), 0o644)
	c, used, err := Load(p)
	base, berr := DataBaseDir()
	if berr != nil {
		t.Fatal(berr)
	}
	if err != nil || used != p || c.Workers != 5 || c.DNSServer != "1.1.1.1" ||
		c.ReportsDir != filepath.Join(base, "reports") || c.DataDir != filepath.Join(base, "data") ||
		len(c.Sources) != 3 {
		t.Fatalf("%+v %v", c, err)
	}
	os.WriteFile(p, []byte(`{"workerz": 5}`), 0o644)
	if _, _, err := Load(p); err == nil {
		t.Fatal("unknown key (typo) must be an error")
	}
	os.WriteFile(p, []byte(`{"workers": 9999, "timeout_sec": 0}`), 0o644)
	if c, _, _ := Load(p); c.Workers != 200 || c.TimeoutSec != 15 {
		t.Fatalf("clamp: %+v", c)
	}
	if _, _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("explicit missing file must error")
	}
}

func TestExampleConfigLoads(t *testing.T) {
	c, _, err := Load("../../osintmap.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.UIPort != 8787 || c.MaxAttachmentMB != 25 || len(c.LeakProviders) != 4 {
		t.Fatalf("%+v", c)
	}
}

// TestLoadPathsIndependentOfCWD is the regression guard for centralised
// storage: the same configuration must resolve to the same absolute data and
// report directories no matter which directory the process runs in.
func TestLoadPathsIndependentOfCWD(t *testing.T) {
	base, err := DataBaseDir()
	if err != nil {
		t.Fatal(err)
	}
	wantData, wantReports := filepath.Join(base, "data"), filepath.Join(base, "reports")

	from := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.Chdir(from); err != nil {
		t.Fatal(err)
	}

	// Use an explicit empty config so the test is hermetic and does not depend
	// on a config file that happens to exist on the host.
	p := filepath.Join(from, "empty.json")
	if err := os.WriteFile(p, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.DataDir != wantData || c.ReportsDir != wantReports {
		t.Fatalf("CWD-relative paths: data=%q reports=%q, want %q / %q", c.DataDir, c.ReportsDir, wantData, wantReports)
	}
	if filepath.IsAbs(c.DataDir) == false || filepath.IsAbs(c.ReportsDir) == false {
		t.Fatal("resolved paths must be absolute")
	}
}
