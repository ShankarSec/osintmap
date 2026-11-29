package presentation

import (
	"strings"
	"testing"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
	"osintmap/internal/priority"
	"osintmap/internal/relation"
	"osintmap/internal/sources"
)

var testNow = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func sampleSnap() *model.Snapshot {
	return &model.Snapshot{
		Tool: "osintmap 0.16.0", Domain: "example.com", Version: model.SnapshotVersion,
		StartedAt: testNow.Add(-time.Hour), FinishedAt: testNow,
		Sources: []model.SourceResult{{Name: "crtsh", Count: 4}, {Name: "otx", Error: "HTTP 503"}},
		Assets: []model.Asset{
			{Name: "example.com", Alive: true, DNS: model.DNSRecords{Status: "ok", A: []string{"1.2.3.4"}}},
			{Name: "www.example.com", Alive: false, DNS: model.DNSRecords{Status: "ok", A: []string{"1.2.3.4"}}},
		},
		Findings: []model.Finding{{ID: "F1", Severity: "high", Confidence: "high", Category: "dns", Asset: "example.com", Title: "t"}},
		Evidence: []model.Evidence{
			{ID: "E1", Source: "dns", FetchedAt: testNow, SHA256: "abc"},
			{ID: "E2", Source: "dns", FetchedAt: testNow, SHA256: ""},
		},
		Risk: &model.RiskReport{Overall: 42, Level: "medium"},
	}
}

func TestPhaseDesignTokens(t *testing.T) {
	seen := map[string]bool{}
	for _, th := range ThemeOptions() {
		p := Palette(th)
		if p.Name != th || p.Label == "" || p.Background == "" || p.Accent == "" {
			t.Fatalf("incomplete palette %+v", p)
		}
		if seen[p.Background] {
			t.Fatal("themes share a background")
		}
		seen[p.Background] = true
		css := p.CSS()
		for _, token := range []string{"--bg", "--surface", "--border", "--text", "--accent", "--chart-1"} {
			if !strings.Contains(css, token) {
				t.Fatalf("missing token %s", token)
			}
		}
	}
	if Palette(ParseTheme("nonsense")).Name != ThemeMidnight {
		t.Fatal("unknown theme must fall back")
	}
}

func TestPhaseSummaryFromRealData(t *testing.T) {
	s := Build(sampleSnap(), Input{Generated: testNow, ReportID: "R-1",
		Provenance:  []evidence.Provenance{evidence.FromEvidence(sampleSnap().Evidence[0])},
		Reliability: []sources.Reliability{{SourceID: "crtsh", Provider: "crt.sh", Score: 0.9, Level: "high"}},
		Disagreements: []sources.Disagreement{{ID: "D-001", Field: "dns.A", Entity: "example.com",
			Sources: []string{"a", "b"}, Explanation: "sources disagree"}},
		Priorities: []priority.Score{{ID: "P1", Entity: "example.com", Value: 0.7, Level: "medium-priority"}},
	})
	if s.Meta.Target != "example.com" || s.Meta.Status != "partial collection" {
		t.Fatalf("bad meta: %+v", s.Meta)
	}
	if s.Executive.TotalEvidence != 2 || s.Executive.Verified != 1 || s.Executive.Unverified != 1 || s.Executive.Conflicting != 1 {
		t.Fatalf("bad executive: %+v", s.Executive)
	}
	if s.Executive.UniqueEntities < 4 {
		t.Fatalf("entity count: %d", s.Executive.UniqueEntities)
	}
	if len(s.Sources) != 2 || !s.Sources[0].HasReliability || s.Sources[1].Status != "failed" {
		t.Fatalf("bad sources: %+v", s.Sources)
	}
	if len(s.Conflicts) != 1 || len(s.Metrics) != 8 || len(s.Timeline) < 4 {
		t.Fatal("missing aggregated sections")
	}
	if !strings.Contains(s.FinalAssessment, "No conclusion") {
		t.Fatal("final assessment missing honesty caveat")
	}
	if len(s.Distribution) == 0 || len(s.Confidence) == 0 {
		t.Fatal("missing distributions")
	}
}

// TestInvestigationIDIsNotTheTarget guards the report-accuracy fix: the target
// domain must never be printed in the investigation-ID field.
func TestInvestigationIDIsNotTheTarget(t *testing.T) {
	s := Build(sampleSnap(), Input{ReportID: "SCAN-20261118T110000Z"})
	if s.Meta.InvestigationID != "SCAN-20261118T110000Z" {
		t.Fatalf("investigation ID = %q, want the supplied real identifier", s.Meta.InvestigationID)
	}
	if s.Meta.InvestigationID == s.Meta.Target {
		t.Fatal("investigation ID must not equal the target")
	}
	noID := Build(sampleSnap(), Input{})
	if noID.Meta.InvestigationID == noID.Meta.Target {
		t.Fatal("missing identifier must be explicit, not the target")
	}
}

func TestRiskLabelNeverImpliesSafeOnIncomplete(t *testing.T) {
	if got := RiskLabel("none", 0, true); got != "none observed - collection incomplete" {
		t.Fatalf("incomplete zero score must be qualified, got %q", got)
	}
	if got := RiskLabel("none", 0, false); got != "none" {
		t.Fatalf("complete zero score should be unqualified, got %q", got)
	}
	if got := RiskLabel("", 0, false); got != "not computed" {
		t.Fatalf("missing level must be explicit, got %q", got)
	}
}

func TestTimelineUsesOneTimeFormat(t *testing.T) {
	s := Build(sampleSnap(), Input{Generated: testNow})
	for _, e := range s.Timeline {
		if _, err := time.Parse(time.RFC3339, e.Time); err != nil {
			t.Fatalf("timeline event %q is not RFC3339: %v", e.Time, err)
		}
	}
}

func TestIncompleteDNSIsReflectedInRisk(t *testing.T) {
	snap := sampleSnap()
	snap.Sources = nil // no failed source results
	snap.Apex.LookupErrors = 2
	snap.Risk = &model.RiskReport{Overall: 0, Level: "none"}
	s := Build(snap, Input{})
	if s.Meta.Status != "partial collection" {
		t.Fatalf("failed DNS lookups must mark collection partial: %+v", s.Meta)
	}
	if s.RiskLevel != "none observed - collection incomplete" {
		t.Fatalf("zero score with failed lookups must be qualified: %q", s.RiskLevel)
	}
}

func TestPhaseSummaryEmptyAndNil(t *testing.T) {
	s := Build(nil, Input{})
	if s.Meta.Target != unavailable || s.Executive.Narrative != unavailable {
		t.Fatal("nil snapshot must be explicit")
	}
	e := Build(&model.Snapshot{Domain: "empty.test"}, Input{})
	if e.Executive.TotalEvidence != 0 || e.Meta.Status != "complete" {
		t.Fatal("empty snapshot should not invent data")
	}
}

func TestPhaseChartsEscapeAndCap(t *testing.T) {
	p := Palette(ThemeMidnight)
	evil := `<script>alert(1)</script>" onload="x`
	svg := BarsSVG("Counts", []Bucket{{Label: evil, Value: 3}, {Label: "normal", Value: 1}}, p)
	if strings.Contains(svg, "<script") || strings.Contains(svg, `onload="x`) {
		t.Fatalf("chart injected markup: %s", svg)
	}
	if !strings.Contains(svg, "&lt;script&gt;") {
		t.Fatal("label not escaped")
	}
	if empty := BarsSVG("Empty", nil, p); !strings.Contains(empty, unavailable) {
		t.Fatal("missing empty state")
	}
	if g := GaugeSVG("Coverage", 2, 4, p); !strings.Contains(g, "2/4") {
		t.Fatal("gauge denominator missing")
	}
	if a := ASCIIBars([]Bucket{{Label: evil, Value: 2}}, 20); !strings.Contains(a, "2") {
		t.Fatal("ASCII chart empty")
	}
	timeline := TimelineSVG([]EventLine{{Time: "t", Category: "evidence", Detail: evil}}, p)
	if strings.Contains(timeline, "<script") {
		t.Fatal("timeline injected markup")
	}
}

func TestPhaseGraphSVGLimitsAndSafety(t *testing.T) {
	p := Palette(ThemeCyber)
	nodes := make([]relation.Node, 100)
	for i := range nodes {
		nodes[i] = relation.Node{ID: "host:<img src=x onerror=alert(1)>" + string(rune('a'+i%26)), Type: "host", Risk: i}
	}
	inv := &relation.Investigation{Graph: relation.Graph{Nodes: nodes}}
	g := GraphSVG(inv, p, 10)
	if strings.Contains(g, "<img") {
		t.Fatal("graph injected markup")
	}
	if !strings.Contains(g, "&lt;img") {
		t.Fatal("graph label not escaped")
	}
	if !strings.Contains(g, "Showing the 10 highest-risk") {
		t.Fatal("graph cap not reported")
	}
	if empty := GraphSVG(nil, p, 10); !strings.Contains(empty, unavailable) {
		t.Fatal("missing graph empty state")
	}
}
