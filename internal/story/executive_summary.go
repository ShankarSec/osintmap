package story

import (
	"fmt"
	"strings"

	"osintmap/internal/scoring"
)

// ExecutiveSummary is a short, decision-oriented narrative. It states what
// was observed, the assessment and the confidence without technical detail.
func ExecutiveSummary(in Input, findings []Finding, conf scoring.Confidence) string {
	var b strings.Builder
	claim := strings.TrimSpace(in.ClaimedIdentity)
	if claim != "" {
		fmt.Fprintf(&b, "The sender claimed to represent %s. ", claim)
	}
	if len(findings) == 0 {
		b.WriteString("No adverse authentication, identity, link or attachment findings were observed. ")
	} else {
		fmt.Fprintf(&b, "The investigation recorded %d adverse findings. ", len(findings))
	}
	groups := map[string]int{}
	for _, f := range findings {
		groups[f.Group]++
	}
	if groups["authentication"] > 0 {
		b.WriteString("Sender authentication did not fully validate. ")
	}
	if groups["url"] > 0 {
		b.WriteString("The message contained suspicious links. ")
	}
	if groups["attachment"] > 0 {
		b.WriteString("The message carried a high-risk attachment. ")
	}
	if groups["identity"] > 0 {
		b.WriteString("The claimed sender identity was inconsistent with the observed headers. ")
	}
	if in.Assessment != nil {
		fmt.Fprintf(&b, "The composite risk score is %d of 100 (%s). ", in.Assessment.Score, in.Assessment.Severity)
	}
	fmt.Fprintf(&b, "Assessment confidence is %s. ", conf)
	if in.CampaignCount > 0 {
		fmt.Fprintf(&b, "The findings cluster into %d campaign(s). ", in.CampaignCount)
	}
	return strings.TrimSpace(b.String())
}
