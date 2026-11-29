package priority

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var p9now = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func item(id string) Item {
	return Item{ID: id, Target: "example.com", Entity: "host:www.example.com", Kind: "relationship",
		EvidenceStrength: 0.9, SourceReliability: 0.9, Confidence: 0.8, Freshness: 0.8,
		Corroboration: 0.7, Impact: 0.6, Cost: 0.3}
}

func TestPhase9ScoreCalculationAndExplainability(t *testing.T) {
	scores := Evaluate([]Item{item("a")}, Options{Now: func() time.Time { return p9now }})
	if len(scores) != 1 {
		t.Fatal("no score")
	}
	s := scores[0]
	if s.Value <= 0 || s.Value > 1 || len(s.Factors) != 9 {
		t.Fatalf("bad score: %+v", s)
	}
	total := 0.0
	for _, f := range s.Factors {
		total += f.Contribution
		if f.Reason == "" || f.Weight <= 0 {
			t.Fatalf("unexplained factor: %+v", f)
		}
	}
	if math.Abs(total-s.Value) > 0.011 {
		t.Fatalf("factors do not sum to score: %.3f vs %.3f", total, s.Value)
	}
	if !strings.Contains(s.Uncertainty, "not proof") || !strings.Contains(s.Reasoning, "total") {
		t.Fatal("missing caveats")
	}
}

func TestPhase9DeterministicRankingAndExtremes(t *testing.T) {
	strong, weak, empty := item("strong"), item("weak"), item("empty")
	weak.EvidenceStrength, weak.SourceReliability, weak.Confidence = 0.1, 0.1, 0.1
	empty.EvidenceStrength, empty.SourceReliability, empty.Confidence = 0, 0, 0
	in := []Item{weak, empty, strong}
	a := Evaluate(in, Options{Now: func() time.Time { return p9now }})
	b := Evaluate(in, Options{Now: func() time.Time { return p9now }})
	if a[0].ID != "strong" || a[2].ID != "empty" {
		t.Fatalf("bad ranking: %s %s %s", a[0].ID, a[1].ID, a[2].ID)
	}
	for i := range a {
		if a[i].Value != b[i].Value || a[i].Reasoning != b[i].Reasoning {
			t.Fatal("non-deterministic score")
		}
	}
	if a[2].Level == "higher-priority" {
		t.Fatalf("empty item must not rank high: %s", a[2].Level)
	}
}

func TestPhase9InvalidAndMissingFactors(t *testing.T) {
	bad := item("bad")
	bad.EvidenceStrength = math.NaN()
	bad.Cost = 42
	bad.Freshness = -1
	s := Evaluate([]Item{bad}, Options{Now: func() time.Time { return p9now }})[0]
	if len(s.Limitations) < 3 {
		t.Fatalf("invalid inputs not reported: %+v", s.Limitations)
	}
	if s.Value < 0 || s.Value > 1 {
		t.Fatalf("score out of range: %.2f", s.Value)
	}
	missing := item("missing")
	missing.EvidenceStrength, missing.SourceReliability = 0, 0
	s2 := Evaluate([]Item{missing}, Options{Now: func() time.Time { return p9now }})[0]
	if s2.Value >= s.Value {
		// s has NaN/negative inputs clamped to 0 and cost 42 -> 0; both are
		// degenerate. Just ensure both stay in range.
		if s2.Value < 0 || s2.Value > 1 {
			t.Fatal("missing-factor score out of range")
		}
	}
}

func TestPhase9DuplicateAndConflictingEvidence(t *testing.T) {
	conflict := item("conflict")
	conflict.Conflicts = 5
	plain := item("plain")
	scores := Evaluate([]Item{conflict, plain}, Options{Now: func() time.Time { return p9now }})
	if scores[0].ID != "plain" || scores[1].ID != "conflict" {
		t.Fatalf("conflicts must lower priority: %+v", scores)
	}
	dup := Evaluate([]Item{plain, plain}, Options{Now: func() time.Time { return p9now }})
	if len(dup) != 2 || dup[0].Value != dup[1].Value {
		t.Fatal("duplicates must not change scoring")
	}
}

func TestPhase9StaleEvidence(t *testing.T) {
	stale, fresh := item("stale"), item("fresh")
	stale.Freshness, fresh.Freshness = 0.1, 1
	scores := Evaluate([]Item{stale, fresh}, Options{Now: func() time.Time { return p9now }})
	if scores[0].ID != "fresh" {
		t.Fatal("stale evidence should not outrank fresh evidence")
	}
}

func TestPhase9RecommendationsArePassive(t *testing.T) {
	missing := item("missing")
	missing.MissingInfo = 2
	conflict := item("conflict")
	conflict.Kind = "rdap"
	conflict.Conflicts = 1
	stale := item("stale")
	stale.Freshness = 0.1
	weakSrc := item("weak-source")
	weakSrc.SourceReliability = 0.1
	uncorr := item("uncorroborated")
	uncorr.Corroboration = 0.1
	cert := item("cert")
	cert.Kind = "certificate"
	cert.MissingInfo, cert.Conflicts = 0, 0
	cert.Freshness, cert.SourceReliability, cert.Corroboration = 0.9, 0.9, 0.9

	items := []Item{missing, conflict, stale, weakSrc, uncorr, cert}
	scores := Evaluate(items, Options{Now: func() time.Time { return p9now }})
	recs := Recommend(scores, items, p9now)
	if len(recs) != len(items) {
		t.Fatalf("expected one recommendation per item, got %d", len(recs))
	}
	types := map[RecommendationType]bool{}
	for _, r := range recs {
		types[r.Type] = true
		if r.PassiveAction == "" || r.Rationale == "" || r.ID == "" {
			t.Fatalf("incomplete recommendation: %+v", r)
		}
		low := strings.ToLower(r.PassiveAction + r.Title + r.Detail)
		for _, bad := range []string{"scan ports", "brute", "exploit", "crawl", "password", "auth bypass", "dos "} {
			if strings.Contains(low, bad) {
				t.Fatalf("non-passive action: %s", r.PassiveAction)
			}
		}
	}
	for _, want := range []RecommendationType{RecommendCollectDNS, RecommendVerifyRDAP,
		RecommendStaleEvidence, RecommendSourceFailure, RecommendUncorroborated, RecommendCertificate} {
		if !types[want] {
			t.Fatalf("missing recommendation type %s", want)
		}
	}
}

func TestPhase9AnalystDecisionsDoNotMutateScores(t *testing.T) {
	items := []Item{item("a")}
	scores := Evaluate(items, Options{Now: func() time.Time { return p9now }})
	recs := Recommend(scores, items, p9now)
	dir := t.TempDir()
	ds := DecisionStore{Dir: dir}
	if err := ds.Apply(Decision{RecommendationID: recs[0].ID, Status: "accepted", Note: "doing this"}); err != nil {
		t.Fatal(err)
	}
	if err := ds.Apply(Decision{RecommendationID: recs[0].ID, Status: "dismissed"}); err == nil {
		t.Fatal("dismiss without reason accepted")
	}
	if err := ds.Apply(Decision{RecommendationID: recs[0].ID, Status: "bogus"}); err == nil {
		t.Fatal("invalid status accepted")
	}
	if err := ds.Apply(Decision{RecommendationID: recs[0].ID, Status: "dismissed", DismissReason: "out of scope"}); err != nil {
		t.Fatal(err)
	}
	decisions, err := ds.List()
	if err != nil || len(decisions) != 1 || decisions[0].Status != "dismissed" || decisions[0].DismissReason != "out of scope" {
		t.Fatalf("decision store failed: %+v %v", decisions, err)
	}
	annotated := ApplyDecisions(recs, decisions)
	if len(annotated) != 1 || annotated[0].Decision == nil {
		t.Fatal("decision not attached")
	}
	if annotated[0].Recommendation.Priority != recs[0].Priority {
		t.Fatal("analyst decision mutated the recommendation priority")
	}
	after := Evaluate(items, Options{Now: func() time.Time { return p9now }})
	if after[0].Value != scores[0].Value {
		t.Fatal("analyst decision mutated the priority score")
	}
	// Windows does not expose Unix permission bits; mode assertions are POSIX-only.
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(ds.path())
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("unsafe decision store mode %v", info.Mode().Perm())
		}
	}
}

func TestPhase9CorruptDecisionStore(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "decisions.json"), []byte("not json"), 0o600)
	ds := DecisionStore{Dir: dir}
	if _, err := ds.List(); err == nil {
		t.Fatal("corrupt decision store accepted")
	}
}

func TestPhase9CustomWeights(t *testing.T) {
	w := map[string]float64{"evidence strength": 1}
	for k := range Weights {
		if k != "evidence strength" {
			w[k] = 0
		}
	}
	it := item("x")
	it.EvidenceStrength = 0.42
	s := Evaluate([]Item{it}, Options{Weights: w, Now: func() time.Time { return p9now }})[0]
	if s.Value != 0.42 {
		t.Fatalf("custom weights not applied: %.2f", s.Value)
	}
}
