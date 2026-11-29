package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osintmap/internal/rbac"
)

// BUG-002 regression: the v2 contract promises defanged indicators. Stored
// e-mail results may still contain live URLs, so the adapter must defang at
// the output boundary.
func TestV2DefangsStoredEmailIndicators(t *testing.T) {
	s := fixture(t, 1)
	run := filepath.Join(s.emailRoot(), "2026-11-13_1200")
	body := `{"emails":[{"id":"abc","subject":"Click http://evil.test/phish now","from":"a@evil.test","score":80,"verdict":"High-Risk Phishing","indicators":[{"type":"url","value":"http://evil.test/phish","hash":"abc"}]}]}`
	if err := os.WriteFile(filepath.Join(run, "results.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := s.Handler()
	for _, path := range []string{"/api/v2/emails", "/api/v2/iocs", "/api/v2/evidence"} {
		rec := get(srv, path, "127.0.0.1:8787")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		out := rec.Body.String()
		for _, live := range []string{"http://evil.test", "https://evil.test", "a@evil.test"} {
			if strings.Contains(out, live) {
				t.Errorf("%s leaked live indicator %q: %s", path, live, out)
			}
		}
	}
}

// BUG-006 regression: the Reports screen's Report column must not be blank.
func TestV2ReportsHaveID(t *testing.T) {
	s := fixture(t, 1)
	rec := get(s.Handler(), "/api/v2/reports", "127.0.0.1:8787")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"id":`) {
		t.Fatalf("reports projection missing id: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"id":""`) {
		t.Fatal("reports projection has an empty id")
	}
}

// BUG-008 regression: analyst notes must record the configured role rather
// than a hardcoded Administrator value.
func TestNoteRecordsConfiguredRole(t *testing.T) {
	s := fixture(t, 1)
	s.Role = rbac.RoleAnalyst
	w := mutation(s, http.MethodPost, "/api/notes", `{"domain":"example.com","text":"analyst note"}`, true)
	if w.Code != http.StatusOK {
		t.Fatalf("note rejected: %d %s", w.Code, w.Body.String())
	}
	b, err := os.ReadFile(s.notesPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"role":"Analyst"`) {
		t.Fatalf("wrong note role: %s", b)
	}
	if strings.Contains(string(b), `"role":"Administrator"`) {
		t.Fatalf("hardcoded role leaked: %s", b)
	}
}
