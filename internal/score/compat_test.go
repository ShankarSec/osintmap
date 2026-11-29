package score

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
	"osintmap/internal/scoring"
)

// legacyAsset is a verbatim copy of the pre-refactor algorithm. It is kept in
// tests only, as an oracle for Sprint 1 backward compatibility.
func legacyAsset(name string, hs []hit) model.AssetRisk {
	ar := model.AssetRisk{Asset: name, Categories: map[string]int{}}
	for _, h := range hs {
		if h.sev == model.SevHigh {
			ar.HasHigh = true
		}
	}
	by := map[string][]hit{}
	for _, h := range hs {
		by[h.cat] = append(by[h.cat], h)
	}
	total := 0
	for _, cat := range catOrder {
		list := by[cat]
		if len(list) == 0 {
			continue
		}
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].points != list[j].points {
				return list[i].points > list[j].points
			}
			return list[i].text < list[j].text
		})
		eff := 0.0
		w := 1.0
		for _, h := range list {
			eff += float64(h.points) * w
			pts := int(math.Round(float64(h.points) * w))
			ar.Reasons = append(ar.Reasons, model.RiskReason{Category: cat, Severity: h.sev, Points: pts,
				Text: fmt.Sprintf("+%d [%s] %s: %s", pts, strings.ToUpper(h.sev), cat, h.text)})
			w *= decay
		}
		got := int(math.Round(eff))
		if cap := Caps[cat]; got > cap {
			ar.Reasons = append(ar.Reasons, model.RiskReason{Category: cat, Severity: "info",
				Text: fmt.Sprintf("cap: %s limited to %d points (would have been %d)", cat, cap, got)})
			got = cap
		}
		ar.Categories[cat] = got
		total += got
	}
	if total > 100 {
		total = 100
	}
	ar.Score, ar.Level = total, Level(total)
	if ar.HasHigh {
		ar.Level = atLeast(ar.Level, "high")
	}
	return ar
}

func sampleHits() []hit {
	out := []hit{}
	cats := []string{CatLeaks, CatLookalike, CatDNSAuth, CatExposure}
	for i := 0; i < 40; i++ {
		cat := cats[i%len(cats)]
		sev := model.SevLow
		if i%7 == 0 {
			sev = model.SevHigh
		} else if i%3 == 0 {
			sev = model.SevMedium
		}
		id := fmt.Sprintf("F%03d", i)
		out = append(out, hit{cat: cat, sev: sev, points: sevPoints(sev, "finding"),
			text: fmt.Sprintf("finding %02d", i), id: id,
			evidence: []scoring.Evidence{scoring.NewEvidenceRef(id, "finding", "snapshot", "finding")}})
	}
	return out
}

func TestScoreAssetMatchesLegacyOracle(t *testing.T) {
	hits := sampleHits()
	want := legacyAsset("example.com", hits)
	got, assessment := scoreAsset("example.com", hits)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("legacy output changed:\n got %+v\nwant %+v\nreasons got=%v want=%v",
			got, want, got.Reasons, want.Reasons)
	}
	if assessment.Score != got.Score || assessment.Level != got.Level {
		t.Fatalf("assessment mismatch: %+v vs %+v", assessment, got)
	}
	if len(assessment.Factors) != len(got.Reasons) {
		t.Fatalf("factors=%d reasons=%d", len(assessment.Factors), len(got.Reasons))
	}
	if assessment.Subject.Kind != "asset" || len(assessment.Evidence) == 0 {
		t.Fatalf("assessment metadata missing: %+v", assessment)
	}
	for i, f := range assessment.Factors {
		if f.Formatted() != got.Reasons[i].Text {
			t.Fatalf("reason %d: %q vs %q", i, f.Formatted(), got.Reasons[i].Text)
		}
	}
}

func TestAssessMatchesComputeOnSnapshot(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	s := &model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com", StartedAt: now,
		Sources: []model.SourceResult{{Name: "crtsh", Count: 2}},
		Assets:  []model.Asset{{Name: "example.com", Type: "apex"}},
		Findings: []model.Finding{
			{ID: "F1", Category: "leaks", Severity: model.SevHigh, Asset: "example.com", Title: "credential leak"},
			{ID: "F2", Category: "takeover", Severity: model.SevHigh, Asset: "a.example.com", Title: "dangling CNAME"},
			{ID: "F3", Category: "email-auth", Severity: model.SevMedium, Asset: "example.com", Title: "missing SPF"},
			{ID: "F4", Category: "headers", Severity: model.SevLow, Asset: "b.example.com", Title: "missing header"},
		},
	}
	rep := Compute(s)
	assessments := Assess(s)
	if len(assessments) != len(rep.Assets) {
		t.Fatalf("assessments=%d assets=%d", len(assessments), len(rep.Assets))
	}
	byAsset := map[string]scoring.RiskAssessment{}
	for _, a := range assessments {
		byAsset[a.Subject.ID] = a
	}
	for _, ar := range rep.Assets {
		a, ok := byAsset[ar.Asset]
		if !ok || a.Score != ar.Score || a.Level != ar.Level {
			t.Fatalf("asset %s mismatch: %+v vs %+v", ar.Asset, a, ar)
		}
	}
	d := DomainAssess(s)
	if d.Score != rep.Overall || d.Level != rep.Level || d.Subject.Kind != "domain" {
		t.Fatalf("domain assessment %+v vs overall %d/%s", d, rep.Overall, rep.Level)
	}
	if len(d.Limitations) != len(rep.Incomplete) {
		t.Fatalf("limitations not carried: %v", d.Limitations)
	}
}

func TestPenaltyAndLevelUnchanged(t *testing.T) {
	if Penalty(0) != 0 || Penalty(1) != 5 || Penalty(200) != MaxPenalty {
		t.Fatal("penalty math changed")
	}
	if Level(0) != "none" || Level(1) != "low" || Level(25) != "medium" || Level(50) != "high" || Level(75) != "critical" {
		t.Fatal("level thresholds changed")
	}
}
