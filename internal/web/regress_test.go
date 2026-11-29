package web

import (
	"os"
	"strings"
	"testing"
)

// BUG-089: API errors must not echo local file paths.
func TestAPIErrorsDoNotLeakPaths(t *testing.T) {
	s := fixture(t, 1)
	// corrupt the stored scan so loading fails with a path-bearing error
	entries, _ := s.Store.List("example.com", "scan")
	if err := os.WriteFile(entries[0].Path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := get(s.Handler(), "/api/scan?domain=example.com", "127.0.0.1:1")
	if w.Code != 404 {
		t.Fatalf("code %d", w.Code)
	}
	if strings.Contains(w.Body.String(), entries[0].Path) || strings.Contains(w.Body.String(), s.Store.Dir) {
		t.Fatalf("path leaked: %s", w.Body.String())
	}
}
