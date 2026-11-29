package scoring_test

import (
	"context"
	"testing"
	"time"

	"osintmap/internal/email"
	"osintmap/internal/lookalike"
	"osintmap/internal/model"
	"osintmap/internal/priority"
	"osintmap/internal/relation"
	"osintmap/internal/score"
	"osintmap/internal/scoring"
)

// checkAssessment is shared by every engine integration assertion.
func checkAssessment(t *testing.T, name string, a *scoring.RiskAssessment) {
	t.Helper()
	if a == nil {
		t.Fatalf("%s: nil assessment", name)
	}
	if a.Subject.Kind == "" || a.Score < 0 || a.Normalized < 0 || a.Normalized > 1 {
		t.Fatalf("%s: subject/score invalid: %+v", name, a)
	}
	if len(a.Factors) == 0 {
		t.Fatalf("%s: no factors", name)
	}
	if a.Explanation == "" || a.GeneratedAt.IsZero() {
		t.Fatalf("%s: explanation/time missing", name)
	}
	for i, f := range a.Factors {
		if f.Category == "" || f.Severity == "" || f.Confidence == "" {
			t.Fatalf("%s factor %d missing shared models: %+v", name, i, f)
		}
	}
}

func TestAllEnginesEmitSharedRiskAssessment(t *testing.T) {
	// Domain engine.
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	snap := &model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com", StartedAt: now,
		Assets: []model.Asset{{Name: "example.com", Type: "apex"}},
		Findings: []model.Finding{
			{ID: "F1", Category: "takeover", Severity: model.SevHigh, Asset: "example.com", Title: "dangling CNAME"},
			{ID: "F2", Category: "email-auth", Severity: model.SevMedium, Asset: "example.com", Title: "weak SPF"},
		},
	}
	for i, a := range score.Assess(snap) {
		checkAssessment(t, "score/asset", &a)
		if a.Score != score.Compute(snap).Assets[i].Score {
			t.Fatalf("domain score changed")
		}
	}
	da := score.DomainAssess(snap)
	checkAssessment(t, "score/domain", &da)

	// Email engine.
	r := email.AnalyzeFile(context.Background(), "../../testdata/emails/phish-paypal-1.eml", email.Options{})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	ea := r.Assessment()
	checkAssessment(t, "email", ea)
	if ea.Score != r.Score || ea.Confidence == "" {
		t.Fatalf("email projection mismatch %+v", ea)
	}

	// Look-alike engine.
	cert := now.Add(-2 * 24 * time.Hour)
	cand := model.LookalikeCandidate{Domain: "paypa1.com", Registered: true, MX: []string{"mx.evil.test."}, LatestCert: &cert, Technique: "homoglyph", Unicode: "а"}
	la := lookalike.Assess(&cand, now)
	checkAssessment(t, "lookalike", la)
	if la.Subject.Kind != "lookalike" {
		t.Fatalf("lookalike subject %+v", la.Subject)
	}

	// Priority engine.
	ps := priority.Evaluate([]priority.Item{{ID: "lead", Target: "example.com", Entity: "mail.example.com",
		EvidenceStrength: 0.9, SourceReliability: 0.8, Confidence: 0.9, Freshness: 0.7,
		Corroboration: 0.6, Impact: 0.8}}, priority.Options{Now: func() time.Time { return now }})
	if len(ps) != 1 {
		t.Fatal("priority evaluate")
	}
	pa := ps[0].Assessment()
	checkAssessment(t, "priority", pa)
	if pa.Normalized != ps[0].Value {
		t.Fatal("priority normalized value changed")
	}

	// Relationship path engine.
	paths := []relation.Path{{Entities: []string{"a.example.com", "203.0.113.1"},
		Relationships: []relation.Relationship{{ID: "r1", SourceEntity: "a.example.com", DestEntity: "203.0.113.1",
			Type: "resolves", Evidence: []string{"E0001"}, Sources: []string{"resolver"},
			Timestamp: now, Confidence: "high", Observed: true}}}}
	ranked := relation.RankPaths(paths, relation.RankOptions{
		EvidenceQuality: map[string]float64{"E0001": 1}, SourceReliability: map[string]float64{"resolver": 1},
		Now: func() time.Time { return now },
	})
	if len(ranked) != 1 {
		t.Fatal("rank paths")
	}
	ra := ranked[0].Assessment()
	checkAssessment(t, "relation", ra)
	if ra.Normalized != ranked[0].Score {
		t.Fatal("path normalized value changed")
	}
}

func TestSeverityAndConfidenceAreConsistentAcrossEngines(t *testing.T) {
	if scoring.SeverityForScore(90).Rank() <= scoring.SeverityForScore(60).Rank() {
		t.Fatal("severity ordering")
	}
	if scoring.ConfidenceHigh.Weight() <= scoring.ConfidenceMedium.Weight() ||
		scoring.ConfidenceMedium.Weight() <= scoring.ConfidenceLow.Weight() {
		t.Fatal("confidence ordering")
	}
	if got := scoring.Raise(scoring.SeverityLow, scoring.SeverityHigh); got != scoring.SeverityHigh {
		t.Fatalf("raise %s", got)
	}
}
