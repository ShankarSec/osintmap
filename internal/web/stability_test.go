package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
	"osintmap/internal/report"
)

// TestSprint24AllAPIsRespond exercises every registered route with an empty
// query. Missing domain parameters must produce a controlled 4xx, never a 5xx.
func TestSprint24AllAPIsRespond(t *testing.T) {
	s := fixture(t, 2)
	h := s.Handler()
	legacy := []string{
		"/api/product", "/api/me", "/api/domains", "/api/scan", "/api/graph",
		"/api/diff", "/api/emails", "/api/emails/run", "/api/overview", "/api/evidence",
		"/api/sources", "/api/timeline", "/api/coverage", "/api/dashboard", "/api/reports",
		"/api/report", "/api/assets", "/api/findings", "/api/statistics", "/api/providers",
		"/api/search", "/api/constellation", "/api/posture", "/api/charts", "/api/history",
		"/api/audit", "/api/plugins", "/api/export/file",
	}
	v2 := []string{
		"cases", "ips", "emails", "authentication", "iocs", "correlation",
		"campaigns", "evidence", "story", "reports", "mitre", "health",
		"openapi.json", "docs",
	}
	for _, path := range legacy {
		rec := get(h, path, "127.0.0.1:8787")
		if rec.Code >= 500 {
			t.Errorf("legacy %s returned %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	for _, path := range v2 {
		full := "/api/v2/" + path
		rec := get(h, full, "127.0.0.1:8787")
		if rec.Code >= 500 {
			t.Errorf("v2 %s returned %d: %s", full, rec.Code, rec.Body.String())
		}
	}
}

// TestSprint24BoundaryQueries verifies hostile pagination/risk inputs cannot
// panic or produce unbounded responses.
func TestSprint24BoundaryQueries(t *testing.T) {
	s := fixture(t, 2)
	h := s.Handler()
	queries := []string{
		"?page=-1&per_page=0", "?page=999999999999&per_page=999999",
		"?min_risk=99&max_risk=1", "?sort=does_not_exist&order=desc",
		"?q=%00%01%02", "?from=9999&to=0001", "?filter.nope=x",
	}
	for _, q := range queries {
		rec := get(h, "/api/v2/cases"+q, "127.0.0.1:8787")
		if rec.Code != http.StatusOK {
			t.Fatalf("query %s returned %d", q, rec.Code)
		}
		var env struct {
			Data []json.RawMessage `json:"data"`
			Meta struct {
				PerPage int `json:"per_page"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("query %s produced invalid JSON: %v", q, err)
		}
		if env.Meta.PerPage > 200 || len(env.Data) > 200 {
			t.Fatalf("query %s returned unbounded data: %d rows, per_page=%d", q, len(env.Data), env.Meta.PerPage)
		}
	}
}

// TestSprint24ReportExports generates every report format and verifies the
// sealed folder integrity.
func TestSprint24ReportExports(t *testing.T) {
	dir := t.TempDir()
	snap := &model.Snapshot{
		Version: model.SnapshotVersion, Domain: "example.com",
		StartedAt: time.Now(), FinishedAt: time.Now(),
		Apex: model.Apex{NS: []string{"ns1.example.net"}},
	}
	snap.Findings = append(snap.Findings, model.Finding{
		ID: "F-1", Severity: "high", Category: "takeover",
		Asset: "host.example.com", Title: "Possible takeover (x)",
	})
	d := &report.Data{Snapshot: snap, Domain: "example.com", Generated: time.Now(), Folder: dir}
	root, err := report.NewFolder(dir, "example.com", time.Now(), "sprint24")
	if err != nil {
		t.Fatal(err)
	}
	formats, unsupported, err := report.ParseFormats("txt,html,pdf,all")
	if err != nil || len(unsupported) > 0 {
		t.Fatalf("formats: %v %v %v", formats, unsupported, err)
	}
	written, err := report.Write(root, d, formats, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) < 3 {
		t.Fatalf("too few report artifacts: %v", written)
	}
	res, err := evidence.Verify(root)
	if err != nil || !res.Clean() {
		t.Fatalf("report folder failed integrity check: %+v %v", res, err)
	}
	for _, name := range []string{"SHA256SUMS.txt", "assets.csv", "findings.csv", "graph.json", "evidence.json", "snapshot.json"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
}

// TestSprint24NavigationAssets verifies every local script/link resolves and
// that the Simple-mode contract is intact after the Sprint 23 restructure.
func TestSprint24NavigationAssets(t *testing.T) {
	html := asset(t, "index.html")
	re := regexp.MustCompile(`(?:src|href)="([^"]+)"`)
	for _, m := range re.FindAllStringSubmatch(html, -1) {
		ref := m[1]
		if strings.HasPrefix(ref, "http:") || strings.HasPrefix(ref, "https:") || strings.HasPrefix(ref, "//") {
			t.Fatalf("external asset reference: %s", ref)
		}
		if ref == "" || ref == "#" || strings.HasPrefix(ref, "?") || strings.Contains(ref, "?") {
			continue // dynamic route such as /theme.css?name=midnight
		}
		if strings.HasPrefix(ref, "/") {
			continue // server route, not an embedded asset
		}
		if _, err := staticFS.ReadFile("static/" + ref); err != nil {
			t.Errorf("broken asset reference %s: %v", ref, err)
		}
	}
	app := asset(t, "app.js")
	views := map[string]bool{}
	for _, m := range regexp.MustCompile(`data-view="([^"]+)"`).FindAllStringSubmatch(html, -1) {
		views[m[1]] = true
	}
	for view := range views {
		if !strings.Contains(app, view+": loadV2(") && !strings.Contains(app, view+": load") {
			t.Errorf("nav entry %s has no loader", view)
		}
	}
	if strings.Count(html, `data-tier="simple"`) != 5 {
		t.Fatal("Simple mode navigation is not five screens")
	}
}
