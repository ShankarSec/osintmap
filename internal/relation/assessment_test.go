package relation

import (
	"math"
	"testing"
	"time"

	"osintmap/internal/scoring"
)

func TestRankedPathAssessmentPreservesNativeValues(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	paths := []Path{{
		Entities: []string{"host:a.example.com", "ip:203.0.113.1"},
		Relationships: []Relationship{{
			ID: "r1", SourceEntity: "host:a.example.com", DestEntity: "ip:203.0.113.1",
			Type: "resolves", Evidence: []string{"E0001"}, Sources: []string{"resolver"},
			Timestamp: now, Confidence: "high", Observed: true,
		}},
	}}
	ranked := RankPaths(paths, RankOptions{
		EvidenceQuality:   map[string]float64{"E0001": 1},
		SourceReliability: map[string]float64{"resolver": 1},
		Now:               func() time.Time { return now },
	})
	if len(ranked) != 1 {
		t.Fatalf("ranked=%d", len(ranked))
	}
	sp := ranked[0]
	a := sp.Assessment()
	if a == nil {
		t.Fatal("nil assessment")
	}
	if math.Abs(a.Normalized-sp.Score) > 1e-9 || a.Score != int(math.Round(sp.Score*100)) {
		t.Fatalf("projection %d/%v vs %v", a.Score, a.Normalized, sp.Score)
	}
	if len(a.Factors) != len(sp.Reasons) || a.Level != sp.Level || a.Explanation != sp.Explanation {
		t.Fatalf("factors=%d/%d level=%s/%s", len(a.Factors), len(sp.Reasons), a.Level, sp.Level)
	}
	if len(a.Limitations) != len(sp.Warnings) {
		t.Fatalf("warnings %v vs %v", a.Limitations, sp.Warnings)
	}
	if a.Subject.Kind != "path" || a.Subject.ID != "host:a.example.com>ip:203.0.113.1" {
		t.Fatalf("subject %+v", a.Subject)
	}
	if len(a.Evidence) != 1 || a.Evidence[0].ID != "E0001" {
		t.Fatalf("evidence %+v", a.Evidence)
	}
	if a.Confidence == scoring.ConfidenceUnknown || a.Severity == "" {
		t.Fatalf("models %s/%s", a.Confidence, a.Severity)
	}
	for i, f := range a.Factors {
		if f.Code == "" || f.Category != "Path" || math.Abs(f.Effective-sp.Reasons[i].Contribution) > 1e-9 {
			t.Fatalf("factor %d %+v", i, f)
		}
	}
}
