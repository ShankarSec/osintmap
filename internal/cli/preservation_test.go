package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osintmap/internal/evidence"
)

// TestSprint6VerifyCommand proves the extended `osintmap verify` checks the
// custody chain and still preserves the legacy SHA256SUMS output contract.
func TestSprint6VerifyCommand(t *testing.T) {
	dir := t.TempDir()
	m := evidence.NewManager("analyst")
	bundle := evidence.CaseBundle{
		CaseID: "CASE-6", Email: []byte("From: a@example.test\n\nbody\n"),
		Headers:  []byte("Authentication-Results: mx; spf=fail\n"),
		Analysis: map[string]int{"score": 10}, Owner: "analyst", User: "analyst",
	}
	if err := m.WriteBundle(dir, bundle); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("verify", dir, "-q")
	if code != 0 || !strings.Contains(out, "match") || !strings.Contains(out, "integrity: healthy") {
		t.Fatalf("verify failed: %d %q %q", code, out, errOut)
	}
	if err := os.WriteFile(filepath.Join(dir, "analysis.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run("verify", dir, "-q")
	if code != 1 || !strings.Contains(out, "MODIFIED  analysis.json") {
		t.Fatalf("tamper not detected by CLI: %d %q", code, out)
	}
}
