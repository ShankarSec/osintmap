package priority

import (
	"math"
	"testing"
	"time"

	"osintmap/internal/scoring"
)

func TestPriorityAssessmentPreservesNativeValues(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	items := []Item{
		{ID: "strong", Target: "example.com", Entity: "mail.example.com", EvidenceStrength: 1, SourceReliability: 1, Confidence: 1, Freshness: 1, Corroboration: 1, Impact: 1},
		{ID: "weak", Target: "example.com", Entity: "old.example.com", EvidenceStrength: 0.1, SourceReliability: 0.1, Confidence: 0.1, Freshness: 0.1, Corroboration: 0.1, Impact: 0.1, Conflicts: 5},
	}
	scores := Evaluate(items, Options{Now: func() time.Time { return now }})
	if len(scores) != 2 {
		t.Fatalf("scores=%d", len(scores))
	}
	for _, s := range scores {
		a := s.Assessment()
		if a == nil {
			t.Fatal("nil assessment")
		}
		if math.Abs(a.Normalized-s.Value) > 1e-9 || a.Score != int(math.Round(s.Value*100)) {
			t.Fatalf("%s: normalized %v vs %v, score %d", s.ID, a.Normalized, s.Value, a.Score)
		}
		if len(a.Factors) != len(s.Factors) || a.Level != s.Level || a.Explanation != s.Reasoning {
			t.Fatalf("%s: factors=%d/%d level=%s/%s", s.ID, len(a.Factors), len(s.Factors), a.Level, s.Level)
		}
		if a.Subject.Kind != "priority" || a.Subject.ID != s.ID || a.GeneratedAt != s.CalculatedAt {
			t.Fatalf("%s: subject/time %+v", s.ID, a.Subject)
		}
		if len(a.Evidence) == 0 || len(a.Limitations) != len(s.Limitations) {
			t.Fatalf("%s: evidence/limitations %+v", s.ID, a)
		}
		if a.Severity == "" || a.Confidence == "" {
			t.Fatalf("%s: missing models", s.ID)
		}
		for i, f := range a.Factors {
			if f.Code == "" || f.Category != "Priority" || f.RawPoints != int(math.Round(s.Factors[i].Contribution*100)) {
				t.Fatalf("%s factor %d %+v", s.ID, i, f)
			}
		}
	}
}

func TestCustomWeightAssessmentExactPin(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	items := []Item{{ID: "one", Target: "example.com", Entity: "asset", EvidenceStrength: 0.42}}
	scores := Evaluate(items, Options{Weights: map[string]float64{"evidence strength": 1}, Now: func() time.Time { return now }})
	if len(scores) != 1 || scores[0].Value != 0.42 {
		t.Fatalf("legacy value changed: %+v", scores)
	}
	a := scores[0].Assessment()
	if a.Score != 42 || a.Normalized != 0.42 {
		t.Fatalf("assessment projection %d/%v", a.Score, a.Normalized)
	}
	if a.Confidence == scoring.ConfidenceUnknown {
		t.Fatal("confidence not populated")
	}
}
