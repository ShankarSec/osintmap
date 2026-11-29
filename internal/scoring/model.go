// Package scoring defines the shared, explainable risk model used by every
// OSINTMAP scoring engine. It is intentionally independent of internal/model
// and internal/email so no adapter can introduce an import cycle.
//
// The framework does not change any engine's numeric behaviour in Sprint 1:
// adapters emit the same scores, reasons, levels and verdicts as before while
// also producing a common RiskAssessment for the v2 API.
package scoring

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity is a bounded, ordered label. It is separate from confidence: a
// finding can be severe but weakly supported.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
	SeverityNone     Severity = "none"
)

// ParseSeverity accepts case-insensitive labels and maps the empty string to
// SeverityInfo (the conservative default used for uncapped informational rows).
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "none":
		return SeverityNone
	default:
		return SeverityInfo
	}
}

// Rank orders severities from none (0) to critical (4).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// Raise returns the higher of two severities.
func Raise(a, floor Severity) Severity {
	if a.Rank() < floor.Rank() {
		return floor
	}
	return a
}

// SeverityForScore maps a 0-100 score to the domain/email level vocabulary.
func SeverityForScore(score int) Severity {
	switch {
	case score >= 75:
		return SeverityCritical
	case score >= 50:
		return SeverityHigh
	case score >= 25:
		return SeverityMedium
	case score >= 1:
		return SeverityLow
	default:
		return SeverityNone
	}
}

// Confidence describes how well the evidence supports a factor, not how
// serious it is.
type Confidence string

const (
	ConfidenceHigh    Confidence = "high"
	ConfidenceMedium  Confidence = "medium"
	ConfidenceLow     Confidence = "low"
	ConfidenceUnknown Confidence = "unknown"
)

// ParseConfidence accepts the three legacy labels plus common aliases.
func ParseConfidence(s string) Confidence {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "moderate-to-high", "strong":
		return ConfidenceHigh
	case "medium", "moderate", "moderate-to-low":
		return ConfidenceMedium
	case "low", "weak":
		return ConfidenceLow
	default:
		return ConfidenceUnknown
	}
}

// Weight is the numeric contribution used when aggregating confidence.
func (c Confidence) Weight() float64 {
	switch c {
	case ConfidenceHigh:
		return 1
	case ConfidenceMedium:
		return 0.6
	case ConfidenceLow:
		return 0.3
	}
	return 0
}

// Evidence is a traceable observation behind a factor. Value must already be
// defanged by the producing engine; scoring never re-fangs or resolves it.
type Evidence struct {
	ID     string `json:"id,omitempty"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Value  string `json:"value"`
}

// NewEvidence builds one evidence reference.
func NewEvidence(kind, source, value string) Evidence {
	return Evidence{Kind: kind, Source: source, Value: value}
}

// NewEvidenceRef builds a reference that carries a stable evidence ID from an
// upstream store (findings, relationships, provenance records).
func NewEvidenceRef(id, kind, source, value string) Evidence {
	return Evidence{ID: id, Kind: kind, Source: source, Value: value}
}

// EvidenceIDs returns the non-empty IDs of a set of evidence references.
func EvidenceIDs(in []Evidence) []string {
	out := make([]string, 0, len(in))
	for _, e := range in {
		if e.ID != "" {
			out = append(out, e.ID)
		}
	}
	return out
}

// Subject identifies what was assessed.
type Subject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// RiskFactor is one traceable contribution to a score. RawPoints is what the
// rule fired with; Points is the effective contribution after category decay
// and caps. Text is the original, already-defanged human text.
type RiskFactor struct {
	Code        string     `json:"code"`
	Category    string     `json:"category"`
	RawPoints   int        `json:"raw_points"`
	Points      int        `json:"points"`
	Effective   float64    `json:"effective,omitempty"` // unrounded contribution used for category totals
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Text        string     `json:"text,omitempty"`
	Explanation string     `json:"explanation,omitempty"`
	Display     string     `json:"display,omitempty"` // exact legacy one-line reason, when one exists
	Evidence    []Evidence `json:"evidence,omitempty"`
}

// IsCap reports whether this row records a category cap rather than a rule.
func (f RiskFactor) IsCap() bool { return f.Code == CodeCap }

// Formatted renders the legacy one-line reason used by domain and e-mail
// reports, e.g. "+20 [HIGH] Authentication: SPF failed".
func (f RiskFactor) Formatted() string {
	if f.IsCap() {
		return f.Explanation
	}
	if f.Display != "" {
		return f.Display
	}
	if f.Text == "" {
		return fmt.Sprintf("+%d %s: %s", f.Points, f.Category, f.Explanation)
	}
	return fmt.Sprintf("+%d [%s] %s: %s", f.Points, strings.ToUpper(string(f.Severity)), f.Category, f.Text)
}

// Cap records a category limit that was applied during assessment.
type Cap struct {
	Category string `json:"category"`
	Limit    int    `json:"limit"`
	Raw      int    `json:"raw"`
}

// RiskAssessment is the common output of every scoring engine.
type RiskAssessment struct {
	Subject         Subject        `json:"subject"`
	Score           int            `json:"score"`      // canonical 0-100
	Normalized      float64        `json:"normalized"` // 0-1; Score/100 unless the engine uses native 0-1
	Level           string         `json:"level,omitempty"`
	Severity        Severity       `json:"severity"`
	Verdict         string         `json:"verdict,omitempty"`
	Confidence      Confidence     `json:"confidence"`
	ConfidenceScore float64        `json:"confidence_score"`
	Factors         []RiskFactor   `json:"factors"`
	Evidence        []Evidence     `json:"evidence,omitempty"`
	CapsApplied     []Cap          `json:"caps_applied,omitempty"`
	CategoryTotals  map[string]int `json:"category_totals,omitempty"`
	Explanation     string         `json:"explanation"`
	Limitations     []string       `json:"limitations,omitempty"`
	GeneratedAt     time.Time      `json:"generated_at"`
}

// BuildExplanation renders a deterministic, human-readable factor list.
func BuildExplanation(a RiskAssessment) string {
	lines := make([]string, 0, len(a.Factors)+2)
	for _, f := range a.Factors {
		lines = append(lines, f.Formatted())
	}
	lines = append(lines, fmt.Sprintf("TOTAL %d (confidence %s)", a.Score, a.Confidence))
	if a.Verdict != "" {
		lines = append(lines, "VERDICT "+a.Verdict)
	}
	return strings.Join(lines, "\n")
}

// MergeEvidence returns unique evidence references in first-seen order.
func MergeEvidence(groups ...[]Evidence) []Evidence {
	out := []Evidence{}
	seen := map[string]bool{}
	for _, group := range groups {
		for _, e := range group {
			k := e.ID + "|" + e.Kind + "|" + e.Source + "|" + e.Value
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, e)
		}
	}
	return out
}

// MergeConfidence aggregates factor confidences, ignoring unknown (cap) rows.
func MergeConfidence(factors []RiskFactor) (Confidence, float64) {
	sum, n := 0.0, 0
	for _, f := range factors {
		if f.Confidence == ConfidenceUnknown {
			continue
		}
		sum += f.Confidence.Weight()
		n++
	}
	if n == 0 {
		return ConfidenceUnknown, 0
	}
	v := sum / float64(n)
	switch {
	case v >= 0.8:
		return ConfidenceHigh, v
	case v >= 0.45:
		return ConfidenceMedium, v
	default:
		return ConfidenceLow, v
	}
}

// SortFactors orders factors by points descending, then category and text for
// deterministic output. It is used by adapters that need a stable narrative.
func SortFactors(factors []RiskFactor) {
	sort.SliceStable(factors, func(i, j int) bool {
		if factors[i].Points != factors[j].Points {
			return factors[i].Points > factors[j].Points
		}
		if factors[i].Category != factors[j].Category {
			return factors[i].Category < factors[j].Category
		}
		return factors[i].Text < factors[j].Text
	})
}
