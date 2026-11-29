package sources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"osintmap/internal/model"
)

var p7now = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func TestPhase7RegistryAndReliability(t *testing.T) {
	r := NewRegistry()
	spec, _ := DefaultSpec("crtsh")
	if err := r.Register(spec); err != nil {
		t.Fatal(err)
	}
	rel, ok := r.Evaluate("crtsh", p7now)
	if !ok || rel.Level != "unevaluated" || rel.Score != 0 {
		t.Fatalf("no-history source must be unevaluated: %+v", rel)
	}
	for i := 0; i < 9; i++ {
		if err := r.RecordOutcome("crtsh", Outcome{At: p7now.Add(time.Duration(i) * time.Hour),
			Status: "ok", Records: 10, DurationMs: 100}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RecordOutcome("crtsh", Outcome{At: p7now.Add(10 * time.Hour), Status: "partial",
		Records: 3, Error: "page limit"}); err != nil {
		t.Fatal(err)
	}
	rel, _ = r.Evaluate("crtsh", p7now.Add(11*time.Hour))
	if rel.Score < 0.6 || rel.Level == "unevaluated" || len(rel.Factors) != 5 {
		t.Fatalf("reliability too low: %+v", rel)
	}
	for _, f := range rel.Factors {
		if f.Explanation == "" || f.Observed == "" || f.Weight <= 0 {
			t.Fatalf("unexplained factor: %+v", f)
		}
	}
	if len(rel.Limitations) == 0 || !strings.Contains(rel.Explanation, "not a verdict") {
		t.Fatal("limitations or caveat missing")
	}
	rec, ok := r.Get("crtsh")
	if !ok || rec.TotalAttempts != 10 || rec.TotalSuccesses != 10 || len(rec.History) != 10 {
		t.Fatalf("bad record: %+v", rec)
	}
}

func TestPhase7FailuresDoNotLookReliable(t *testing.T) {
	r := NewRegistry()
	_, _ = DefaultSpec("otx")
	r.Register(Spec{ID: "otx", Provider: "OTX", Category: CategoryPassiveDNS})
	for i := 0; i < 5; i++ {
		r.RecordOutcome("otx", Outcome{Status: "failed", Error: "timeout"})
	}
	rel, _ := r.Evaluate("otx", p7now)
	if rel.Score >= 0.4 || rel.Level == "high" {
		t.Fatalf("all-failed source should be low: %+v", rel)
	}
}

func TestPhase7FailureClassification(t *testing.T) {
	cases := []struct {
		err    error
		status int
		body   []byte
		want   FailureClass
		absent bool
	}{
		{errors.New("context deadline exceeded"), 0, nil, FailureTimeout, false},
		{errors.New("request timed out"), 0, nil, FailureTimeout, false},
		{context.DeadlineExceeded, 0, nil, FailureTimeout, false},
		{errors.New("HTTP 429 rate limited from x"), 429, nil, FailureRateLimited, false},
		{errors.New("HTTP 401 from x"), 401, nil, FailureAuth, false},
		{errors.New("HTTP 403 forbidden"), 403, nil, FailureAuth, false},
		{errors.New("json unmarshal failed"), 0, nil, FailureParse, false},
		{errors.New("not a JSON array"), 200, nil, FailureInvalid, false},
		{errors.New("NXDOMAIN for host"), 0, nil, FailureNoRecord, true},
		{errors.New("HTTP 404 from x"), 404, nil, FailureNoRecord, true},
		{errors.New("HTTP 503 from x"), 503, nil, FailureUnavailable, false},
		{errors.New("connection refused"), 0, nil, FailureUnavailable, false},
		{nil, 200, []byte("  "), FailureNoData, false},
		{nil, 0, nil, FailureNoData, false},
		{errors.New("something odd"), 0, nil, FailureUnknown, false},
	}
	for _, tc := range cases {
		got := Classify(tc.err, tc.status, tc.body)
		if got.Class != tc.want || got.MeansAbsent != tc.absent {
			t.Errorf("err=%v status=%d -> %+v, want %s absent=%v", tc.err, tc.status, got, tc.want, tc.absent)
		}
		if !strings.Contains(got.Explanation, "negative finding") &&
			!strings.Contains(got.Explanation, "corroborate") {
			t.Errorf("class %s missing absence caveat: %s", got.Class, got.Explanation)
		}
	}
}

func TestPhase7Disagreements(t *testing.T) {
	observations := []Observation{
		{Field: "dns.A", Entity: "example.com", Source: "resolver-a", Value: "1.2.3.4",
			ObservedAt: p7now, CollectedAt: p7now, EvidenceID: "E1", Available: true},
		{Field: "dns.A", Entity: "example.com", Source: "resolver-b", Value: "5.6.7.8",
			ObservedAt: p7now, CollectedAt: p7now, EvidenceID: "E2", Available: true},
		// Same value from a third source: corroboration, not a new conflict.
		{Field: "dns.A", Entity: "example.com", Source: "resolver-c", Value: "1.2.3.4",
			Available: true},
		// Duplicate copy from the same source must not count as disagreement.
		{Field: "dns.A", Entity: "example.com", Source: "resolver-a", Value: "9.9.9.9",
			Available: true},
		// Failed source is excluded.
		{Field: "dns.A", Entity: "example.com", Source: "resolver-d", Value: "0.0.0.0",
			Available: false, Failure: "timeout"},
	}
	d := Detect(observations, p7now)
	if len(d) != 1 {
		t.Fatalf("expected 1 disagreement, got %d: %+v", len(d), d)
	}
	got := d[0]
	if len(got.Values) != 4 || got.Resolution != "unresolved" || got.Confidence != "low" {
		t.Fatalf("bad disagreement: %+v", got)
	}
	if len(got.Reasons) == 0 || !strings.Contains(got.Explanation, "neither is declared correct") {
		t.Fatal("no reasons or adjudication caveat")
	}
	for _, v := range got.Values {
		if v.Source == "resolver-d" {
			t.Fatal("failed source included in disagreement")
		}
	}
}

func TestPhase7OutcomeFromSourceResult(t *testing.T) {
	ok := OutcomeFromSourceResult(model.SourceResult{Name: "crtsh", Count: 5, DurationMs: 10}, p7now)
	if ok.Status != "ok" || ok.Records != 5 {
		t.Fatalf("bad ok outcome: %+v", ok)
	}
	failed := OutcomeFromSourceResult(model.SourceResult{Name: "crtsh", Error: "boom"}, p7now)
	if failed.Status != "failed" {
		t.Fatalf("bad failed outcome: %+v", failed)
	}
	partial := OutcomeFromSourceResult(model.SourceResult{Name: "crtsh", Partial: true, PartialReason: "page limit"}, p7now)
	if partial.Status != "partial" {
		t.Fatalf("bad partial outcome: %+v", partial)
	}
}

func TestPhase7DeterministicAndRender(t *testing.T) {
	r := NewRegistry()
	r.Register(Spec{ID: "b", Provider: "B"})
	r.Register(Spec{ID: "a", Provider: "A"})
	records := r.All()
	if len(records) != 2 || records[0].Spec.ID != "a" || records[1].Spec.ID != "b" {
		t.Fatal("registry not deterministic")
	}
	rels := r.EvaluateAll(p7now)
	text1 := RenderTXT(records, rels, nil)
	text2 := RenderTXT(records, r.EvaluateAll(p7now), nil)
	if text1 != text2 || !strings.Contains(text1, "SOURCE RELIABILITY") {
		t.Fatal("rendering not deterministic")
	}
}

func TestPhase7ConcurrentRecording(t *testing.T) {
	r := NewRegistry()
	r.Register(Spec{ID: "dns", Provider: "DNS"})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			r.RecordOutcome("dns", Outcome{Status: "ok", Records: n})
			_, _ = r.Evaluate("dns", p7now)
		}(i)
	}
	wg.Wait()
	rec, _ := r.Get("dns")
	if rec.TotalAttempts != 50 || rec.TotalSuccesses != 50 {
		t.Fatalf("race lost outcomes: %+v", rec)
	}
}

func TestPhase7InvalidRegistrationAndHistoryCap(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(Spec{}); err == nil {
		t.Fatal("empty ID accepted")
	}
	if err := r.RecordOutcome("missing", Outcome{}); err == nil {
		t.Fatal("unknown source accepted")
	}
	r.Register(Spec{ID: "x"})
	for i := 0; i < 600; i++ {
		r.RecordOutcome("x", Outcome{Status: "ok"})
	}
	rec, _ := r.Get("x")
	if len(rec.History) != 500 || rec.TotalAttempts != 600 {
		t.Fatalf("history cap wrong: %d %d", len(rec.History), rec.TotalAttempts)
	}
}

func TestPhase7LargeDisagreementSet(t *testing.T) {
	var obs []Observation
	for i := 0; i < 1000; i++ {
		obs = append(obs, Observation{Field: "field", Entity: "e", Source: "s" + fmt.Sprint(i%3),
			Value: "v" + fmt.Sprint(i%7), Available: true})
	}
	d := Detect(obs, p7now)
	if len(d) != 1 || len(d[0].Values) != 21 {
		t.Fatalf("large disagreement set failed: %d %+v", len(d), d)
	}
}
