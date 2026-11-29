package score

import (
	"testing"

	"osintmap/internal/model"
	"osintmap/internal/scoring"
)

// BUG-001 regression: severity and category matching in this package is exact,
// while scoring.ParseSeverity is deliberately case-insensitive. Mixed-case
// labels from an enriched/external snapshot used to fall through sevPoints as
// zero-point findings and were silently dropped by compute.add.
func TestMixedCaseSeverityAndCategoryAreCanonicalised(t *testing.T) {
	lower := snap(f("high", "takeover", "example.com", "Possible subdomain takeover (x)"))
	upper := snap(f("High", "Takeover", "example.com", "Possible subdomain takeover (x)"))

	want := Compute(lower)
	got := Compute(upper)
	if got.Overall != want.Overall || got.TopScore != want.TopScore {
		t.Fatalf("mixed-case severity changed score: got %d/%d, want %d/%d",
			got.Overall, got.TopScore, want.Overall, want.TopScore)
	}
	if !got.Assets[0].HasHigh {
		t.Fatal("mixed-case high severity did not set HasHigh")
	}
	if got.Assets[0].Categories[CatExposure] != want.Assets[0].Categories[CatExposure] {
		t.Fatalf("mixed-case category routed differently: %v vs %v",
			got.Assets[0].Categories, want.Assets[0].Categories)
	}

	// The shared assessment must agree with the legacy report.
	a := Assess(upper)
	if len(a) != 1 || a[0].Score != want.Overall || a[0].Severity != scoring.SeverityHigh {
		t.Fatalf("mixed-case assessment mismatch: %+v", a)
	}
	if a[0].Confidence != scoring.ConfidenceHigh {
		t.Fatalf("mixed-case confidence mismatch: %v", a[0].Confidence)
	}
}

func TestMixedCaseLeakSeverityAndCategory(t *testing.T) {
	lower := snap(f("high", "leaks", "example.com", "Credential leak"))
	upper := snap(f("High", "Leaks", "example.com", "Credential leak"))
	if Compute(upper).Overall != Compute(lower).Overall {
		t.Fatal("mixed-case leak finding scored differently")
	}

	// Leak matches are counted when the snapshot has no leak findings.
	s := snap()
	s.Leaks = &model.LeakReport{Matches: []model.LeakMatch{
		{Severity: "High", Provider: "test", Subject: "subject", Asset: "example.com"},
	}}
	if Compute(s).Overall == 0 {
		t.Fatal("mixed-case leak match was dropped")
	}
}

func TestMixedCaseLookalikeLevel(t *testing.T) {
	s := snap()
	s.Lookalikes = &model.LookalikeScan{Candidates: []model.LookalikeCandidate{
		{Domain: "exmple.com", Registered: true, Level: "HIGH", MX: []string{"mx.x."}},
	}}
	r := Compute(s)
	if r.Overall == 0 || !r.Assets[0].HasHigh {
		t.Fatalf("mixed-case lookalike level was dropped: %+v", r)
	}
}
