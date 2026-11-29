package reporting

import (
	"fmt"
	"strings"

	"osintmap/internal/defang"
	"osintmap/internal/story"
)

type section struct {
	Title string
	Lines []string
}

// buildSections derives the report body from the supplied package. Every
// indicator-like string is defanged before it can reach any renderer.
func buildSections(in Input, typ Type) []section {
	safe := func(v string) string { return defang.Text(strings.TrimSpace(v)) }
	var out []section
	add := func(title string, lines []string) {
		if len(lines) == 0 {
			return
		}
		out = append(out, section{Title: title, Lines: lines})
	}
	if in.Story.ExecutiveSummary != "" {
		add("Executive summary", []string{safe(in.Story.ExecutiveSummary)})
	}
	if len(in.Findings) > 0 {
		var lines []string
		for _, f := range in.Findings {
			line := story.Explain(f)
			if f.Severity != "" || f.Confidence != "" {
				line = fmt.Sprintf("[%s/%s] %s", strings.ToUpper(f.Severity), f.Confidence, line)
			}
			lines = append(lines, safe(line))
		}
		add("Findings", lines)
	}
	if in.Assessment != nil {
		add("Risk assessment", []string{safe(in.Story.RiskAssessment)})
	}
	if len(in.Authentication) > 0 {
		add("Authentication", defangAll(in.Authentication))
	}
	if len(in.IOCs) > 0 {
		add("Indicators of compromise", defangAll(in.IOCs))
	}
	if len(in.Campaigns) > 0 {
		add("Campaigns", defangAll(in.Campaigns))
	}
	if len(in.MITRE) > 0 {
		add("MITRE ATT&CK (indicative)", defangAll(in.MITRE))
	}
	if len(in.Evidence) > 0 {
		add("Evidence", defangAll(in.Evidence))
	}
	if in.Story.InvestigationNarrative != "" {
		add("Investigation narrative", []string{safe(in.Story.InvestigationNarrative)})
	}
	if len(in.Recommendations) > 0 {
		add("Recommendations", defangAll(in.Recommendations))
	}
	if len(in.Limitations) > 0 {
		add("Limitations", defangAll(in.Limitations))
	}
	if typ == TypeCompliance {
		add("Compliance note", []string{"Framework references are indicative navigation aids; they are not a compliance attestation."})
	}
	if typ == TypeEvidence {
		add("Chain of custody note", []string{"A locally recorded hash proves integrity relative to hashed bytes; it is not a trusted timestamp."})
	}
	return out
}

func defangAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = defang.Text(strings.TrimSpace(v)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func reportTitle(in Input, typ Type) string {
	if in.Title != "" {
		return defang.Text(in.Title)
	}
	return string(typ) + " investigation report"
}
