package cli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osintmap/internal/evidence"
	"osintmap/internal/product"
	"osintmap/internal/scan"
)

func TestParseInterleaved(t *testing.T) {
	for _, args := range [][]string{
		{"example.com", "--probe", "--report", "txt"},
		{"--probe", "example.com", "--report", "txt"},
		{"--report", "txt", "--probe", "example.com"},
	} {
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		probe := fs.Bool("probe", false, "")
		rep := fs.String("report", "", "")
		pos, err := parseInterleaved(fs, args)
		if err != nil || len(pos) != 1 || pos[0] != "example.com" || !*probe || *rep != "txt" {
			t.Errorf("%v -> pos=%v probe=%v rep=%q err=%v", args, pos, *probe, *rep, err)
		}
	}
}

func run(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := Run(args, &o, &e)
	return code, o.String(), e.String()
}

func TestHelpVersionUnknown(t *testing.T) {
	if c, o, _ := run("help"); c != 0 || !strings.Contains(o, "scan <domain>") {
		t.Fatal("help")
	}
	if c, o, _ := run("version"); c != 0 ||
		!strings.Contains(o, "version:  "+product.Version) ||
		!strings.Contains(o, scan.ToolName()) {
		t.Fatalf("version output must report one consistent identity: %s", o)
	}
	if c, _, _ := run(); c != 2 {
		t.Fatal("no args should be usage error")
	}
	if c, _, e := run("bogus"); c != 2 || !strings.Contains(e, "unknown command") {
		t.Fatal("unknown")
	}
	if c, _, _ := run("scan"); c != 2 {
		t.Fatal("scan without domain")
	}
	if c, _, e := run("scan", "1.2.3.4"); c != 2 || !strings.Contains(e, "IP") {
		t.Fatalf("ip rejected: %d %s", c, e)
	}
	if c, _, _ := run("scan", "example.com", "--report", "docx"); c != 2 {
		t.Fatal("bad format")
	}
	if c, _, _ := run("scan", "example.com", "-q", "-v"); c != 2 {
		t.Fatal("quiet+verbose")
	}
}

func TestVerifyAndInit(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o644)
	if err := evidence.WriteSums(dir); err != nil {
		t.Fatal(err)
	}
	if c, o, _ := run("verify", dir, "-q"); c != 0 || !strings.Contains(o, "match") {
		t.Fatalf("verify ok: %d %s", c, o)
	}
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("y"), 0o644)
	if c, o, _ := run("verify", dir, "-q"); c != 1 || !strings.Contains(o, "MODIFIED  a.txt") {
		t.Fatalf("verify tamper: %d %s", c, o)
	}
	cfg := filepath.Join(t.TempDir(), "o.json")
	if c, _, _ := run("init", "--config", cfg); c != 0 {
		t.Fatal("init")
	}
	if c, _, _ := run("init", "--config", cfg); c != 1 {
		t.Fatal("init must not overwrite")
	}
	if c, o, _ := run("history", "example.com", "--config", cfg); c != 0 || !strings.Contains(o, "no stored scans") {
		t.Fatalf("history: %d %s", c, o)
	}
}
