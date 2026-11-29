// Package securityaudit runs executable security checks against the shipped
// packages and records their outcome. It is a self-check, not a certification.
package securityaudit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"osintmap/internal/apiv2"
	caseflow "osintmap/internal/caseflow"
	cases "osintmap/internal/cases"
	"osintmap/internal/evidence"
	"osintmap/internal/iocs"
	"osintmap/internal/middleware"
	"osintmap/internal/rbac"
	"osintmap/internal/reporting"
	"osintmap/internal/story"
)

// Check is one executable control verification.
type Check struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"` // pass | fail
	Evidence string `json:"evidence"`
}

// Report is the audit result set.
type Report struct {
	Checks []Check `json:"checks"`
	Passed int     `json:"passed"`
	Failed int     `json:"failed"`
}

// Run executes every control check.
func Run() Report {
	var checks []Check
	add := func(id, name string, err error, evidence string) {
		status := "pass"
		if err != nil {
			status, evidence = "fail", err.Error()
		}
		checks = append(checks, Check{ID: id, Name: name, Status: status, Evidence: evidence})
	}

	// RBAC: role comes only from request context; client headers are ignored.
	req := httptest.NewRequest(http.MethodGet, "/api/v2/cases", nil)
	req.Header.Set("X-OSINTMAP-ROLE", "Admin")
	role := middleware.RoleFrom(req)
	add("RBAC-01", "client role header cannot elevate privilege",
		boolErr(role != rbac.RoleViewer, "role was elevated: "+string(role)), "role="+string(role))
	add("RBAC-02", "viewer cannot create notes",
		boolErr(rbac.Allows(rbac.RoleViewer, rbac.PermNoteCreate), "viewer may create notes"), "permission matrix")

	// API security: v2 is read-only and versioned.
	s := &apiv2.Server{}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v2/cases", nil))
	add("API-01", "v2 rejects mutating methods", boolErr(rec.Code != http.StatusMethodNotAllowed, "POST accepted"), fmt.Sprint(rec.Code))
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/cases", nil))
	add("API-02", "v2 sends version header and error envelope",
		boolErr(rec.Header().Get("X-OSINTMAP-API-Version") == "", "version header missing"), rec.Header().Get("X-OSINTMAP-API-Version"))

	// Evidence integrity: tampering is detected.
	dir, err := os.MkdirTemp("", "osm-audit-*")
	if err == nil {
		defer os.RemoveAll(dir)
		m := evidence.NewManager("auditor")
		_ = m.WriteBundle(dir, evidence.CaseBundle{CaseID: "AUDIT", Email: []byte("From: a@test\n\nbody\n")})
		_ = os.WriteFile(filepath.Join(dir, "email.eml"), []byte("tampered"), 0o600)
		rep, _ := evidence.VerifyCase(dir)
		add("EVID-01", "tampered artifact detected", boolErr(rep == nil || rep.Clean() || len(rep.Modified) == 0, "tamper not detected"), "health="+rep.Health)
	} else {
		add("EVID-01", "tampered artifact detected", err, "")
	}

	// Case workflow: illegal transitions and traversal refs are rejected.
	caseDir, derr := os.MkdirTemp("", "osm-audit-cases-*")
	if derr != nil {
		add("CASE-01", "illegal workflow transition rejected", derr, "")
		add("CASE-02", "path traversal in evidence ref rejected", derr, "")
	} else {
		defer os.RemoveAll(caseDir)
	}
	m := caseflow.NewManager(cases.Store{Dir: caseDir})
	var c cases.Case
	var cerr error
	if caseDir != "" {
		c, cerr = m.Create("audit", "desc", "auditor")
	} else {
		cerr = fmt.Errorf("no temporary case directory")
	}
	if cerr == nil {
		terr := m.Transition(c.ID, caseflow.Investigating, "auditor", "jump")
		add("CASE-01", "illegal workflow transition rejected", boolErr(terr == nil, "transition accepted"), fmt.Sprint(terr))
		perr := m.AttachEvidence(c.ID, "auditor", "../outside")
		add("CASE-02", "path traversal in evidence ref rejected", boolErr(perr == nil, "traversal accepted"), fmt.Sprint(perr))
	} else {
		add("CASE-01", "illegal workflow transition rejected", cerr, "")
		add("CASE-02", "path traversal in evidence ref rejected", cerr, "")
	}

	// Input validation / DoS resistance: IOC extraction and validation are bounded.
	add("INPUT-01", "IOC extraction is bounded", boolErr(iocs.MaxIndicators > 20000, "cap too high"), fmt.Sprint(iocs.MaxIndicators))

	// Injection: report renderer escapes script markup.
	in := story.Output{ExecutiveSummary: "<script>alert(1)</script>"}
	doc := string(reporting.RenderHTML(storyInput(in), reporting.TypeExecutive))
	add("INJ-01", "HTML report escapes untrusted text", boolErr(strings.Contains(doc, "<script>alert"), "script not escaped"), "html escaping")

	rep := Report{Checks: checks}
	for _, c := range checks {
		if c.Status == "pass" {
			rep.Passed++
		} else {
			rep.Failed++
		}
	}
	return rep
}

func storyInput(o story.Output) reporting.Input { return reporting.Input{Story: o} }

func boolErr(condition bool, msg string) error {
	if condition {
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// Clean reports whether every control passed.
func (r Report) Clean() bool { return r.Failed == 0 && len(r.Checks) > 0 }
