package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/api"
	"osintmap/internal/audit"
	"osintmap/internal/ratelimit"
	"osintmap/internal/rbac"
	"osintmap/internal/store"
)

func mutation(s *Server, method, path, body string, csrf bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:8787"
	r.Header.Set("Content-Type", "application/json")
	if csrf {
		r.Header.Set("X-OSINTMAP-CSRF", "1")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func envelope(t *testing.T, w *httptest.ResponseRecorder) api.ErrorResponse {
	t.Helper()
	var e api.ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("not a JSON envelope (%d): %s", w.Code, w.Body.String())
	}
	return e
}

func TestSprint0ErrorEnvelopeOnReadEndpoints(t *testing.T) {
	s := fixture(t, 1)
	for _, p := range []string{"/api/scan?domain=missing.test", "/api/graph?domain=missing.test", "/api/emails/run?name=bad"} {
		w := get(s.Handler(), p, "127.0.0.1:8787")
		if w.Code == http.StatusOK {
			t.Fatalf("%s succeeded", p)
		}
		e := envelope(t, w)
		if e.Success || e.ErrorCode == "" || e.Message == "" {
			t.Fatalf("%s: bad envelope %+v", p, e)
		}
	}
}

func TestSprint0HeaderCannotElevatePrivilege(t *testing.T) {
	s := fixture(t, 1)
	s.Role = rbac.RoleViewer
	r := httptest.NewRequest(http.MethodPost, "/api/notes", strings.NewReader(`{"domain":"example.com","text":"privilege escalation attempt"}`))
	r.Host = "127.0.0.1:8787"
	r.Header.Set("X-OSINTMAP-CSRF", "1")
	r.Header.Set("X-OSINTMAP-ROLE", "Admin")
	r.Header.Set("X-Role", "Administrator")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("client header elevated role: %d %s", w.Code, w.Body.String())
	}
	if e := envelope(t, w); e.ErrorCode != api.CodeForbidden {
		t.Fatalf("unexpected code %s", e.ErrorCode)
	}
	if _, err := os.Stat(filepath.Join(s.ReportsDir, "historical", "notes.jsonl")); !os.IsNotExist(err) {
		t.Fatal("denied mutation still wrote a note")
	}
}

func TestSprint0ServerSideMethodPermissions(t *testing.T) {
	s := fixture(t, 1)
	s.Role = rbac.RoleAnalyst
	// Analysts may add notes.
	w := mutation(s, http.MethodPost, "/api/notes", `{"domain":"example.com","text":"analyst note"}`, true)
	if w.Code != http.StatusOK {
		t.Fatalf("analyst note denied: %d %s", w.Code, w.Body.String())
	}
	// Only Admin may archive a report.
	w = mutation(s, http.MethodDelete, "/api/report", `{"target":"example.com"}`, true)
	if w.Code != http.StatusForbidden || envelope(t, w).ErrorCode != api.CodeForbidden {
		t.Fatalf("analyst archived a report: %d %s", w.Code, w.Body.String())
	}
}

func TestSprint0AuditFailureBlocksMutation(t *testing.T) {
	s := fixture(t, 1)
	// Make the audit directory uncreatable without relying on chmod (root can
	// bypass permissions): place a regular file where the directory belongs.
	blocker := filepath.Join(s.ReportsDir, "evidence")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := mutation(s, http.MethodPost, "/api/notes", `{"domain":"example.com","text":"should not persist"}`, true)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("audit failure did not fail operation: %d %s", w.Code, w.Body.String())
	}
	if e := envelope(t, w); e.ErrorCode != api.CodeAuditFailed {
		t.Fatalf("unexpected code %s", e.ErrorCode)
	}
	if _, err := os.Stat(filepath.Join(s.ReportsDir, "historical", "notes.jsonl")); !os.IsNotExist(err) {
		t.Fatal("mutation persisted despite audit failure")
	}
}

func TestSprint0AuditChainAfterMutations(t *testing.T) {
	s := fixture(t, 1)
	s.Role = rbac.RoleAdmin
	for i := 0; i < 2; i++ {
		w := mutation(s, http.MethodPost, "/api/notes", `{"domain":"example.com","text":"chained note"}`, true)
		if w.Code != http.StatusOK {
			t.Fatalf("note %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	rep, err := audit.Validate(filepath.Join(s.ReportsDir, "evidence", "audit-log.jsonl"))
	if err != nil || !rep.Valid || rep.Entries != 4 {
		t.Fatalf("audit chain invalid: %+v %v", rep, err)
	}
}

func TestSprint0RateLimitEnforced(t *testing.T) {
	s := fixture(t, 1)
	g, u, sc := ratelimit.DefaultLimits()
	g.Requests, u.Requests = 2, 2
	s.Limiter = ratelimit.New(g, u, sc)
	h := s.Handler()
	for i := 0; i < 2; i++ {
		if w := get(h, "/api/domains", "127.0.0.1:8787"); w.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	w := get(h, "/api/domains", "127.0.0.1:8787")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit not applied: %d %s", w.Code, w.Body.String())
	}
	if e := envelope(t, w); e.ErrorCode != api.CodeRateLimited {
		t.Fatalf("unexpected code %s", e.ErrorCode)
	}
}

func TestSprint0ScanLockReturnsConflict(t *testing.T) {
	s := fixture(t, 1)
	s.Role = rbac.RoleAdmin
	s.ensureSecurity()
	release, ok := s.Locker.TryLock("scan:example.com", time.Minute)
	if !ok {
		t.Fatal("could not prime lock")
	}
	defer release()
	w := mutation(s, http.MethodPost, "/api/scan", `{"domain":"example.com"}`, true)
	if w.Code != http.StatusConflict || envelope(t, w).ErrorCode != api.CodeConflict {
		t.Fatalf("scan lock not enforced: %d %s", w.Code, w.Body.String())
	}
}

func TestSprint0MeIgnoresClientRoleAndReportsGrants(t *testing.T) {
	s := fixture(t, 1)
	s.Role = rbac.RoleInvestigator
	r := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	r.Host = "127.0.0.1:8787"
	r.Header.Set("X-OSINTMAP-ROLE", "Admin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var me struct {
		Role        string   `json:"role"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.Role != "Investigator" {
		t.Fatalf("client header changed role: %q", me.Role)
	}
	joined := strings.Join(me.Permissions, ",")
	if !strings.Contains(joined, "case:write") || !strings.Contains(joined, "audit:read") {
		t.Fatalf("grants missing: %s", joined)
	}
	if strings.Contains(joined, "user:manage") {
		t.Fatalf("admin grant leaked: %s", joined)
	}
	if len(me.Roles) != 4 {
		t.Fatalf("roles %v", me.Roles)
	}
}

func TestSprint0ConfigRoleIsUsed(t *testing.T) {
	// Server constructed exactly as the CLI does, with a configured role.
	s := &Server{Store: store.Store{Dir: t.TempDir()}, ReportsDir: t.TempDir(), Role: rbac.NormalizeRole("Analyst")}
	w := get(s.Handler(), "/api/domains", "127.0.0.1:8787")
	if w.Code != http.StatusOK {
		t.Fatalf("analyst read denied: %d", w.Code)
	}
	w = mutation(s, http.MethodPut, "/api/finding", `{"id":"F1","status":"resolved"}`, true)
	if w.Code != http.StatusOK {
		t.Fatalf("analyst finding update denied: %d %s", w.Code, w.Body.String())
	}
}
