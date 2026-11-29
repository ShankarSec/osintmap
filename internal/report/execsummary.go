package report

import (
	"fmt"
	"strings"

	"osintmap/internal/model"
)

// topRisks names up to n distinct severity+category pairs, most severe first
// (findings arrive sorted by severity). Info-level findings are context, not
// risks, so they are never listed.
func topRisks(s *model.Snapshot, n int) string {
	var parts []string
	seen := map[string]bool{}
	for _, f := range s.Findings {
		if len(parts) >= n {
			break
		}
		if f.Severity == model.SevInfo {
			continue
		}
		k := f.Severity + "|" + f.Category
		if seen[k] {
			continue
		}
		seen[k] = true
		parts = append(parts, strings.ToLower(f.Severity)+" "+f.Category)
	}
	if len(parts) == 0 {
		return "none among collected data"
	}
	return strings.Join(parts, "; ")
}

// incomplete reports whether the passive picture has gaps (failed or partial sources).
func incomplete(sm Summary) bool { return sm.SourcesFailed > 0 || sm.SourcesPartial > 0 }

// recommendedAction never reads "no findings" as "safe" when collection was incomplete.
func recommendedAction(sm Summary) string {
	switch {
	case sm.High > 0:
		return "Address high-severity findings immediately"
	case sm.Medium > 0:
		return "Review medium-severity findings this week"
	case incomplete(sm):
		return "No urgent action from the data collected, but collection was incomplete: re-run the scan before relying on this"
	}
	return "No urgent action required"
}

// riskText shows the score with its level; a zero score from incomplete data is
// labelled as such instead of "none" (BUG-075).
func riskText(sm Summary) string {
	if sm.RiskLevel == "" {
		return "not computed"
	}
	lvl := sm.RiskLevel
	if lvl == "none" && incomplete(sm) {
		lvl = "none observed - collection incomplete"
	}
	return fmt.Sprintf("%d/100 (%s)", sm.RiskOverall, lvl)
}
