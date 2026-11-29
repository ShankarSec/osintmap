package scoring

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestSeverityAndConfidenceModels(t *testing.T) {
	if ParseSeverity("HIGH") != SeverityHigh || ParseSeverity("") != SeverityInfo {
		t.Fatal("severity parsing")
	}
	if Raise(SeverityLow, SeverityHigh) != SeverityHigh || Raise(SeverityCritical, SeverityHigh) != SeverityCritical {
		t.Fatal("severity raise")
	}
	for _, tc := range []struct {
		score int
		want  Severity
	}{
		{0, SeverityNone}, {1, SeverityLow}, {25, SeverityMedium}, {50, SeverityHigh}, {75, SeverityCritical},
	} {
		if got := SeverityForScore(tc.score); got != tc.want {
			t.Errorf("SeverityForScore(%d)=%s want %s", tc.score, got, tc.want)
		}
	}
	if ParseConfidence("moderate-to-high") != ConfidenceHigh || ParseConfidence("nonsense") != ConfidenceUnknown {
		t.Fatal("confidence parsing")
	}
	if ConfidenceHigh.Weight() != 1 || ConfidenceMedium.Weight() != 0.6 || ConfidenceLow.Weight() != 0.3 || ConfidenceUnknown.Weight() != 0 {
		t.Fatal("confidence weights")
	}
}

func TestEngineDecayCapsAndExactTotals(t *testing.T) {
	e := NewEngine(EngineConfig{
		Name: "test", Order: []string{"Exposure"}, Caps: map[string]int{"Exposure": 30},
		MaxScore: 100, Decay: 0.7, Sort: SortRaw,
		Now: func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) },
	})
	for _, raw := range []int{4, 25, 12} { // deliberately unsorted
		e.Add(RiskFactor{Category: "Exposure", RawPoints: raw, Points: raw,
			Severity: SeverityHigh, Confidence: ConfidenceHigh, Text: "rule " + itoa(raw)})
	}
	a := e.Assessment()
	if a.Score != 30 || a.CategoryTotals["Exposure"] != 30 {
		t.Fatalf("score=%d totals=%v", a.Score, a.CategoryTotals)
	}
	wantPoints := []int{25, 8, 2} // round(25*1), round(12*.7), round(4*.49)
	got := []int{}
	for _, f := range a.Factors {
		if !f.IsCap() {
			got = append(got, f.Points)
		}
	}
	if strings.Join([]string{itoa(got[0]), itoa(got[1]), itoa(got[2])}, ",") != "25,8,2" {
		t.Fatalf("decayed points %v, want %v", got, wantPoints)
	}
	if len(a.CapsApplied) != 1 || a.CapsApplied[0].Raw != 35 || a.CapsApplied[0].Limit != 30 {
		t.Fatalf("caps %+v", a.CapsApplied)
	}
	capLine := a.Factors[len(a.Factors)-1].Formatted()
	if capLine != "cap: Exposure limited to 30 points (would have been 35)" {
		t.Fatalf("cap line %q", capLine)
	}
	if !strings.Contains(a.Explanation, "TOTAL 30") {
		t.Fatalf("explanation %q", a.Explanation)
	}
}

func TestEngineSortModes(t *testing.T) {
	// SortPoints is stable by points; equal points keep insertion order.
	e := NewEngine(EngineConfig{Name: "email", Order: []string{"Links"}, Caps: map[string]int{"Links": 40}, MaxScore: 100, Sort: SortPoints})
	for _, f := range []RiskFactor{
		{Category: "Links", RawPoints: 8, Points: 8, Text: "first", Confidence: ConfidenceHigh},
		{Category: "Links", RawPoints: 20, Points: 20, Text: "second", Confidence: ConfidenceHigh},
		{Category: "Links", RawPoints: 8, Points: 8, Text: "third", Confidence: ConfidenceHigh},
	} {
		e.Add(f)
	}
	a := e.Assessment()
	got := []string{}
	for _, f := range a.Factors {
		got = append(got, f.Text)
	}
	if strings.Join(got, "|") != "second|first|third" {
		t.Fatalf("stable sort broken: %v", got)
	}
	if a.Score != 36 {
		t.Fatalf("score %d", a.Score)
	}

	// SortNone keeps insertion order.
	e2 := NewEngine(EngineConfig{Name: "lookalike", MaxScore: 100, Sort: SortNone})
	e2.Add(RiskFactor{Category: "L", RawPoints: 5, Points: 5, Text: "a", Confidence: ConfidenceHigh})
	e2.Add(RiskFactor{Category: "L", RawPoints: 25, Points: 25, Text: "b", Confidence: ConfidenceHigh})
	a2 := e2.Assessment()
	if a2.Factors[0].Text != "a" || a2.Factors[1].Text != "b" || a2.Score != 30 {
		t.Fatalf("insertion order broken: %+v", a2.Factors)
	}
}

func TestMergeConfidenceAndEvidence(t *testing.T) {
	factors := []RiskFactor{
		{Confidence: ConfidenceHigh}, {Confidence: ConfidenceMedium}, {Confidence: ConfidenceLow},
		{Confidence: ConfidenceUnknown}, // cap row, ignored
	}
	conf, score := MergeConfidence(factors)
	if conf != ConfidenceMedium || math.Abs(score-0.6333333333333333) > 0.001 {
		t.Fatalf("conf %s %v", conf, score)
	}
	if c, s := MergeConfidence([]RiskFactor{{Confidence: ConfidenceUnknown}}); c != ConfidenceUnknown || s != 0 {
		t.Fatalf("empty confidence %s %v", c, s)
	}

	e1 := NewEvidence("url", "body", "hxxps[:]//example[.]test")
	e2 := NewEvidence("url", "body", "hxxps[:]//example[.]test")
	e3 := NewEvidence("finding", "snapshot", "F001")
	got := MergeEvidence([]Evidence{e1, e2}, []Evidence{e3})
	if len(got) != 2 || got[0] != e1 || got[1] != e3 {
		t.Fatalf("evidence merge %+v", got)
	}
	if len(EvidenceIDs(got)) != 0 {
		t.Fatal("IDs should be absent for these evidence refs")
	}
	e1.ID = "E0001"
	if EvidenceIDs([]Evidence{e1})[0] != "E0001" {
		t.Fatal("evidence ID extraction")
	}
}

func TestDisplayAndSortFactors(t *testing.T) {
	f := RiskFactor{Category: "Authentication", RawPoints: 20, Points: 20,
		Severity: SeverityHigh, Text: "DMARC failed", Display: "+20 Authentication: DMARC failed"}
	if f.Formatted() != "+20 Authentication: DMARC failed" {
		t.Fatalf("display %q", f.Formatted())
	}
	f.Display = ""
	if f.Formatted() != "+20 [HIGH] Authentication: DMARC failed" {
		t.Fatalf("default format %q", f.Formatted())
	}
	list := []RiskFactor{
		{Category: "A", Points: 5, Text: "a"}, {Category: "A", Points: 9, Text: "b"},
	}
	SortFactors(list)
	if list[0].Text != "b" {
		t.Fatal("SortFactors did not order by points")
	}
}
