package story

import (
	"fmt"
	"strings"

	"osintmap/internal/scoring"
)

// Input is everything the story engine needs. All fields are optional so the
// engine degrades honestly instead of inventing narrative.
type Input struct {
	ClaimedIdentity string
	Findings        []Finding
	Assessment      *scoring.RiskAssessment
	IOCs            []string
	CampaignNames   []string
	CampaignCount   int
}

// Output is the full narrative package.
type Output struct {
	ExecutiveSummary       string
	AnalystSummary         string
	InvestigationNarrative string
	RiskAssessment         string
	Recommendations        []string
	EvidenceSummary        []string
	CampaignSummary        string
	MITRESummary           []string
	Confidence             string
}

// Generate builds the narrative deterministically from the supplied findings.
func (e Engine) Generate(in Input) Output {
	findings := SortedFindings(in.Findings)
	conf, _ := ConfidenceOf(findings, in.Assessment)
	return Output{
		ExecutiveSummary:       ExecutiveSummary(in, findings, conf),
		AnalystSummary:         AnalystSummary(findings, conf),
		InvestigationNarrative: Narrative(in, findings),
		RiskAssessment:         RiskAssessmentText(in.Assessment),
		Recommendations:        Recommendations(findings, in.CampaignCount),
		EvidenceSummary:        EvidenceSummary(findings),
		CampaignSummary:        CampaignSummary(in.CampaignNames),
		MITRESummary:           MITRESummary(findings),
		Confidence:             string(conf),
	}
}

// Engine is a stateless narrative generator. It emits no scores of its own:
// the risk assessment it renders comes from the shared scoring framework.
type Engine struct{}

// Render produces one of the five requested output modes. Unknown modes fall
// back to the analyst view.
func (o Output) Render(mode string) string {
	var b strings.Builder
	section := func(title, body string) {
		if strings.TrimSpace(body) == "" {
			return
		}
		fmt.Fprintf(&b, "%s\n%s\n\n", title, strings.TrimSpace(body))
	}
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "%s\n", title)
		for _, v := range items {
			fmt.Fprintf(&b, "- %s\n", v)
		}
		b.WriteByte('\n')
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "executive", "management":
		section("EXECUTIVE SUMMARY", o.ExecutiveSummary)
		section("RISK ASSESSMENT", o.RiskAssessment)
		section("CAMPAIGNS", o.CampaignSummary)
		list("RECOMMENDATIONS", o.Recommendations)
	case "soc":
		section("SOC SUMMARY", o.ExecutiveSummary)
		section("FINDINGS", o.AnalystSummary)
		list("RECOMMENDATIONS", o.Recommendations)
		section("MITRE ATT&CK", strings.Join(o.MITRESummary, "\n"))
	case "dfir":
		section("DFIR SUMMARY", o.ExecutiveSummary)
		section("NARRATIVE", o.InvestigationNarrative)
		section("EVIDENCE", strings.Join(o.EvidenceSummary, "\n"))
		section("RISK ASSESSMENT", o.RiskAssessment)
		section("CAMPAIGNS", o.CampaignSummary)
	default: // analyst
		section("EXECUTIVE SUMMARY", o.ExecutiveSummary)
		section("ANALYST SUMMARY", o.AnalystSummary)
		section("NARRATIVE", o.InvestigationNarrative)
		section("RISK ASSESSMENT", o.RiskAssessment)
		list("EVIDENCE", o.EvidenceSummary)
		list("RECOMMENDATIONS", o.Recommendations)
		section("MITRE ATT&CK", strings.Join(o.MITRESummary, "\n"))
	}
	fmt.Fprintf(&b, "Confidence: %s\n", o.Confidence)
	return strings.TrimSpace(b.String())
}

// Modes lists the supported output modes.
func Modes() []string { return []string{"executive", "analyst", "management", "soc", "dfir"} }
