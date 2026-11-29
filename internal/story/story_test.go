package story

import (
	"strings"
	"testing"

	"osintmap/internal/scoring"
)

func sampleInput() Input {
	a := scoring.NewEngine(scoring.EngineConfig{Name: "test", MaxScore: 100})
	a.Add(scoring.RiskFactor{Code: "AUTH-SPF-FAIL", Category: "Authentication", Points: 15, Severity: scoring.SeverityMedium, Confidence: scoring.ConfidenceHigh, Explanation: "sender IP not authorised"})
	assessment := a.Assessment()
	assessment.Severity = scoring.SeverityHigh
	return Input{
		ClaimedIdentity: "Microsoft",
		Findings: []Finding{
			{Group: "authentication", RuleID: "EMAIL-AUTH-003", Text: "SPF failed: the sending server is not authorised", Severity: "medium", Confidence: "high", Explanation: "SPF records do not authorise the connecting server", Evidence: []string{"evil[.]example", "198[.]51[.]100[.]9"}, Source: "header:Authentication-Results"},
			{Group: "authentication", RuleID: "EMAIL-AUTH-002", Text: "DKIM failed according to the receiving server", Severity: "medium", Confidence: "medium", Explanation: "receiver reported DKIM failure", Source: "header:Authentication-Results"},
			{Group: "url", RuleID: "EMAIL-URL-009", Text: "link to look-alike domain micros0ft[.]com", Severity: "high", Confidence: "medium", Explanation: "domain resembles a protected brand", Evidence: []string{"hxxps[:]//micros0ft[.]com/login"}, Source: "body:html/text"},
			{Group: "attachment", RuleID: "EMAIL-ATT-004", Text: "macro-enabled Office document: invoice.docm", Severity: "medium", Confidence: "high", Explanation: "macro-enabled Office document", Evidence: []string{"invoice[.]docm"}, Source: "mime:attachment"},
		},
		Assessment:    &assessment,
		IOCs:          []string{"evil[.]example", "micros0ft[.]com"},
		CampaignNames: []string{"Campaign micros0ft"},
		CampaignCount: 1,
	}
}

func TestNarrativeAccuracy(t *testing.T) {
	o := (Engine{}).Generate(sampleInput())
	all := o.ExecutiveSummary + "\n" + o.AnalystSummary + "\n" + o.InvestigationNarrative
	for _, want := range []string{
		"The sender claimed to represent Microsoft.",
		"SPF validation failed",
		"DKIM verification reported",
		"link was flagged",
		"attachment was flagged",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing narrative phrase %q", want)
		}
	}
	if !strings.Contains(o.ExecutiveSummary, "risk score is 15 of 100") || !strings.Contains(o.ExecutiveSummary, "campaign") {
		t.Fatalf("weak executive summary: %q", o.ExecutiveSummary)
	}
	if !strings.Contains(o.RiskAssessment, "AUTH-SPF-FAIL") {
		t.Fatal("risk assessment lost the factor code")
	}
	if len(o.Recommendations) == 0 || len(o.MITRESummary) == 0 {
		t.Fatal("missing recommendations or MITRE summary")
	}
}

func TestConsistency(t *testing.T) {
	e := Engine{}
	a, b := e.Generate(sampleInput()), e.Generate(sampleInput())
	if a.ExecutiveSummary != b.ExecutiveSummary || a.AnalystSummary != b.AnalystSummary || a.InvestigationNarrative != b.InvestigationNarrative {
		t.Fatal("narrative is not deterministic")
	}
}

func TestEvidenceMatching(t *testing.T) {
	o := (Engine{}).Generate(sampleInput())
	for _, want := range []string{"evil[.]example", "198[.]51[.]100[.]9", "hxxps[:]//micros0ft[.]com/login", "invoice[.]docm"} {
		found := false
		for _, e := range o.EvidenceSummary {
			if e == want {
				found = true
			}
		}
		if !found {
			t.Errorf("evidence %q missing", want)
		}
	}
}

func TestConfidenceValidation(t *testing.T) {
	o := (Engine{}).Generate(sampleInput())
	if o.Confidence != "high" && o.Confidence != "medium" {
		t.Fatalf("invalid aggregate confidence %q", o.Confidence)
	}
	if !strings.Contains(o.AnalystSummary, "Aggregate confidence:") {
		t.Fatal("confidence not stated in analyst summary")
	}
}

func TestOutputModes(t *testing.T) {
	o := (Engine{}).Generate(sampleInput())
	for _, mode := range Modes() {
		out := o.Render(mode)
		if len(out) < 60 || !strings.Contains(out, "Confidence:") {
			t.Fatalf("mode %s produced poor output: %q", mode, out)
		}
		if strings.Contains(out, "https://") || strings.Contains(out, "micros0ft.com") {
			t.Fatalf("mode %s leaked a live indicator", mode)
		}
	}
	if o.Render("unknown") != o.Render("analyst") {
		t.Fatal("unknown mode should fall back to analyst")
	}
}

func TestEmptyInputIsHonest(t *testing.T) {
	o := (Engine{}).Generate(Input{})
	if !strings.Contains(o.ExecutiveSummary, "No adverse") || !strings.Contains(o.RiskAssessment, "unavailable") {
		t.Fatalf("empty input invented narrative: %+v", o)
	}
}
