// Package story turns detections into deterministic, evidence-backed
// narratives. It never invents facts: every sentence is derived from a finding
// or a shared-scoring assessment supplied by the caller.
package story

import (
	"fmt"
	"sort"
	"strings"

	"osintmap/internal/defang"
	"osintmap/internal/scoring"
)

// Finding is the minimal detection view needed for narration. Groups match the
// email finding groups so no new vocabulary is introduced.
type Finding struct {
	Group       string
	RuleID      string
	Text        string
	Severity    string
	Confidence  string
	Explanation string
	Evidence    []string
	Source      string
}

// Explain renders one finding as a single, defanged analyst sentence.
func Explain(f Finding) string {
	text := defang.Text(strings.TrimSpace(f.Text))
	text = strings.TrimSuffix(text, ".")
	switch f.RuleID {
	case "EMAIL-AUTH-003", "AUTH-SPF-FAIL":
		return "SPF validation failed: " + text + "."
	case "EMAIL-AUTH-004":
		return "SPF validation soft-failed: " + text + "."
	case "EMAIL-AUTH-006", "AUTH-DMARC-FAIL":
		return "DMARC validation failed: " + text + "."
	case "EMAIL-AUTH-007", "AUTH-DMARC-ALIGNMENT-FAIL":
		return "DMARC alignment failed: " + text + "."
	case "EMAIL-AUTH-001", "EMAIL-AUTH-002":
		return "DKIM verification reported " + text + "."
	}
	switch {
	case strings.HasPrefix(f.RuleID, "AUTH-DKIM"):
		return "DKIM verification reported " + strings.ToLower(f.Text) + "."
	case strings.HasPrefix(f.RuleID, "EMAIL-ATT"):
		return "The attachment was flagged: " + text + "."
	case strings.HasPrefix(f.RuleID, "EMAIL-URL"):
		return "A link was flagged: " + text + "."
	case strings.HasPrefix(f.RuleID, "EMAIL-IDENT"):
		return "The claimed sender identity is inconsistent: " + text + "."
	default:
		return defang.Text(f.Explanation) + " " + text + "."
	}
}

// SortedFindings returns findings in a stable, group-first order.
func SortedFindings(in []Finding) []Finding {
	out := append([]Finding(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group < out[j].Group
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Text < out[j].Text
	})
	return out
}

// ConfidenceOf aggregates finding confidences through the shared model.
func ConfidenceOf(findings []Finding, a *scoring.RiskAssessment) (scoring.Confidence, float64) {
	if a != nil && len(a.Factors) > 0 {
		return scoring.MergeConfidence(a.Factors)
	}
	var factors []scoring.RiskFactor
	for _, f := range findings {
		factors = append(factors, scoring.RiskFactor{Confidence: scoring.ParseConfidence(f.Confidence)})
	}
	return scoring.MergeConfidence(factors)
}

func evidenceLine(ev []string) string {
	seen := map[string]bool{}
	var out []string
	for _, v := range ev {
		v = defang.Text(strings.TrimSpace(v))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return fmt.Sprint(out)
}
