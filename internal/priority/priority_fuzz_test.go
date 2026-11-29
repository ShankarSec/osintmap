package priority

import (
	"testing"
	"time"
)

// FuzzScores exercises scoring with arbitrary numeric inputs. NaN, infinity,
// negatives and huge values must never produce an invalid score.
func FuzzScores(f *testing.F) {
	f.Add(0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0)
	f.Add(-1.0, 2.0, 0.0, 1.0, 1.0, 1.0, 1.0, 20)
	f.Fuzz(func(t *testing.T, ev, rel, conf, fresh, corr, impact, cost float64, conflicts int) {
		if conflicts < 0 || conflicts > 1000 {
			return
		}
		it := Item{ID: "X", Target: "example.com", Entity: "e", Kind: "finding",
			EvidenceStrength: ev, SourceReliability: rel, Confidence: conf,
			Freshness: fresh, Corroboration: corr, Impact: impact, Cost: cost,
			Conflicts: conflicts}
		s := Evaluate([]Item{it}, Options{Now: func() time.Time { return p9now }})[0]
		if s.Value < 0 || s.Value > 1 {
			t.Fatalf("score out of range: %v", s.Value)
		}
		if len(s.Factors) != 9 || s.Reasoning == "" || s.Uncertainty == "" {
			t.Fatal("incomplete explanation")
		}
		_ = Recommend([]Score{s}, []Item{it}, p9now)
	})
}
