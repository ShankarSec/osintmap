package story

import (
	"fmt"
	"strings"

	"osintmap/internal/scoring"
)

// AnalystSummary lists each finding with its evidence, severity and confidence
// so an analyst can reconstruct the reasoning without opening the .eml.
func AnalystSummary(findings []Finding, conf scoring.Confidence) string {
	var b strings.Builder
	b.WriteString("Analyst summary\n")
	for i, f := range findings {
		fmt.Fprintf(&b, "%d. [%s/%s] %s\n", i+1, strings.ToUpper(f.Severity), f.Confidence, Explain(f))
		if f.Explanation != "" {
			fmt.Fprintf(&b, "   Why: %s\n", f.Explanation)
		}
		if len(f.Evidence) > 0 {
			fmt.Fprintf(&b, "   Evidence: %s (source: %s)\n", evidenceLine(f.Evidence), f.Source)
		}
	}
	fmt.Fprintf(&b, "Aggregate confidence: %s.\n", conf)
	return strings.TrimSpace(b.String())
}

// Narrative is the chronological investigation story.
func Narrative(in Input, findings []Finding) string {
	var b strings.Builder
	b.WriteString("Investigation narrative\n")
	if in.ClaimedIdentity != "" {
		fmt.Fprintf(&b, "The message presented itself as %s. ", in.ClaimedIdentity)
	}
	for _, f := range findings {
		b.WriteString(Explain(f))
		b.WriteByte('\n')
	}
	if len(in.IOCs) > 0 {
		fmt.Fprintf(&b, "%d indicators were extracted and correlated. ", len(in.IOCs))
	}
	if in.CampaignCount > 0 {
		fmt.Fprintf(&b, "%d campaign(s) were identified from shared infrastructure and indicators. ", in.CampaignCount)
	}
	return strings.TrimSpace(b.String())
}

// RiskAssessmentText renders the shared RiskAssessment without changing it.
func RiskAssessmentText(a *scoring.RiskAssessment) string {
	if a == nil {
		return "Risk assessment: unavailable."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Risk assessment: score %d/100, severity %s, confidence %s.\n", a.Score, a.Severity, a.Confidence)
	for _, f := range a.Factors {
		if f.IsCap() {
			b.WriteString(f.Formatted() + "\n")
			continue
		}
		fmt.Fprintf(&b, "- %s: %s (%s confidence, %d points)\n", f.Code, f.Explanation, f.Confidence, f.Points)
	}
	return strings.TrimSpace(b.String())
}
