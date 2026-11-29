package web

import (
	"strings"
	"testing"
)

func asset(t *testing.T, name string) string {
	t.Helper()
	b, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestV2DashboardWiring validates the static SPA contract for Sprints 11-14.
// A real-browser functional test is recorded as NOT PERFORMED.
func TestV2DashboardWiring(t *testing.T) {
	html := asset(t, "index.html")
	app := asset(t, "app.js")
	v2 := asset(t, "v2.js")
	css := asset(t, "style.css")

	for _, view := range []string{
		"v2dashboard", "v2ips", "v2email", "v2investigations", "v2cases", "v2emails", "v2auth",
		"v2iocs", "v2campaigns", "v2graph", "v2mitre", "v2evidence", "v2reports",
	} {
		if !strings.Contains(html, `data-view="`+view+`"`) {
			t.Errorf("index.html missing nav button %s", view)
		}
		if !strings.Contains(app, view+": loadV2") {
			t.Errorf("app.js missing loader for %s", view)
		}
	}
	if !strings.Contains(html, "v2.js") {
		t.Fatal("v2.js not included in the dashboard shell")
	}
	for _, feature := range []string{
		"renderGraph", "createElementNS", "setAttribute", // Sprint 12
		"renderMITRE", "heatmap", // Sprint 13
		"renderEvidence", "Custody", // Sprint 14
		"v2-table", "v2-card", "@media (max-width:700px)", // responsive
	} {
		if !strings.Contains(v2, feature) && !strings.Contains(css, feature) {
			t.Errorf("v2 UI feature %q missing", feature)
		}
	}
	for _, forbidden := range []string{"innerHTML", "outerHTML", "document.write", "eval("} {
		if strings.Contains(v2, forbidden) {
			t.Fatalf("v2.js uses unsafe API %s", forbidden)
		}
	}
	if !strings.Contains(css, "var(--bg") || !strings.Contains(v2, "textContent") {
		t.Fatal("v2 views must use tokens and textContent")
	}
}

// TestSprint23MissionNavigation locks the Simple/Advanced mode contract and
// the one-click paths to IP Analysis and Email Analysis.
func TestSprint23MissionNavigation(t *testing.T) {
	html := asset(t, "index.html")
	app := asset(t, "app.js")
	v2 := asset(t, "v2.js")
	css := asset(t, "style.css")

	simple := []string{"v2dashboard", "v2ips", "v2email", "v2iocs", "v2reports"}
	count := 0
	for _, view := range simple {
		if !strings.Contains(html, `data-view="`+view+`" data-tier="simple"`) {
			t.Errorf("%s is not a primary screen", view)
		}
		count++
	}
	if count != 5 || strings.Count(html, `data-tier="simple"`) != 5 {
		t.Fatal("default navigation must contain exactly five primary screens")
	}
	for _, need := range []string{
		`id="mode-toggle"`, "localStorage", "applyMode", "data-tier",
		"v2ips: loadV2('v2ips')", "v2email: loadV2('v2email')",
		"renderIPAnalysis", "renderUnifiedEmail",
	} {
		if !strings.Contains(html, need) && !strings.Contains(app, need) && !strings.Contains(v2, need) {
			t.Errorf("missing mission-alignment affordance %q", need)
		}
	}
	// Duplicate screens now share one renderer; no renderer was deleted.
	for _, pair := range [][2]string{
		{"command: loadV2('v2dashboard')", "v2dashboard: loadV2('v2dashboard')"},
		{"reports: loadV2('v2reports')", "v2reports: loadV2('v2reports')"},
		{"constellation: loadV2('v2graph')", "v2graph: loadV2('v2graph')"},
		{"evidence: loadV2('v2evidence')", "v2evidence: loadV2('v2evidence')"},
	} {
		if !strings.Contains(app, pair[0]) || !strings.Contains(app, pair[1]) {
			t.Errorf("duplicate path not consolidated: %s / %s", pair[0], pair[1])
		}
	}
	if !strings.Contains(v2, "document.body.appendChild(a)") || !strings.Contains(v2, "setTimeout(function () { URL.revokeObjectURL") {
		t.Fatal("JSON export must attach its anchor and defer URL revocation")
	}
	for _, forbidden := range []string{"var(--fg)", "var(--panel)", "Verify evidence", "timeline sync"} {
		if strings.Contains(css, forbidden) || strings.Contains(v2, forbidden) {
			t.Errorf("UX noise remains: %s", forbidden)
		}
	}
	if !strings.Contains(css, ".v2-edge") || !strings.Contains(css, ".v2-node") {
		t.Fatal("graph must use themed SVG classes")
	}
}
