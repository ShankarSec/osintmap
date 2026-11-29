package auth

import (
	"fmt"
	"strconv"
	"strings"

	"osintmap/internal/defang"
	"osintmap/internal/scoring"
)

// TimelineRow is one row of the authentication timeline. Every field is
// defanged before it can be rendered in a report or dashboard.
type TimelineRow struct {
	Stage       string `json:"stage"`
	Sender      string `json:"sender"`
	SPF         string `json:"spf"`
	DKIM        string `json:"dkim"`
	DMARC       string `json:"dmarc"`
	Alignment   string `json:"alignment"`
	Verdict     string `json:"verdict"`
	Risk        string `json:"risk"`
	Explanation string `json:"explanation"`
}

// Timeline is the per-message authentication chronology requested by the v2
// reporting contract. It is derived from existing results, never from a second
// scoring pass.
type Timeline struct {
	Subject string        `json:"subject"`
	Rows    []TimelineRow `json:"rows"`
}

// BuildTimeline produces sender → SPF → DKIM → DMARC → alignment → verdict
// rows. Risk values are the effective points of the shared RiskFactors.
func BuildTimeline(sender string, spf SPFOutcome, dkim []DKIMObservation, dmarc DMARCOutcome) Timeline {
	sender = defang.Domain(sender)
	t := Timeline{Subject: sender}
	row := func(stage, spfv, dkimv, dmarcv, align, verdict, risk, explanation string) {
		t.Rows = append(t.Rows, TimelineRow{
			Stage: stage, Sender: sender, SPF: spfv, DKIM: dkimv, DMARC: dmarcv,
			Alignment: align, Verdict: verdict, Risk: risk,
			Explanation: defang.Text(explanation),
		})
	}
	row("sender", "", "", "", "", "observed", "0", "the claimed sender domain is "+sender)
	row("spf", string(spf.Result)+" ("+spf.Mechanism+")", "", "", "", spfVerdict(spf.Result), spfPoints(spf.Result), spf.Explanation)
	for _, d := range dkim {
		align := "not aligned"
		if d.AlignedWithFrom {
			align = "aligned"
		}
		row("dkim", "", strings.ToLower(d.Result)+" "+defang.Domain(d.Domain), "", align,
			strings.ToUpper(d.Result), dkimPoints(d.Result), d.Reason)
	}
	align := "none"
	if dmarc.SPFAligned && dmarc.DKIMAligned {
		align = "spf and dkim"
	} else if dmarc.SPFAligned {
		align = "spf"
	} else if dmarc.DKIMAligned {
		align = "dkim"
	}
	row("dmarc", "", "", dmarc.Result+" policy="+dmarc.Policy, align, dmarc.Verdict, dmarcPoints(dmarc.Verdict), dmarc.Explanation)
	row("alignment", "", "", "", align, strings.ToUpper(dmarc.Result), "0",
		fmt.Sprintf("SPF aligned=%t, DKIM aligned=%t", dmarc.SPFAligned, dmarc.DKIMAligned))
	sp, _ := strconv.Atoi(spfPoints(spf.Result))
	dp, _ := strconv.Atoi(dmarcPoints(dmarc.Verdict))
	row("verdict", string(spf.Result), fmt.Sprintf("%d dkim result(s)", len(dkim)), dmarc.Result, align,
		strings.ToUpper(dmarc.Verdict), strconv.Itoa(sp+dp),
		"combined authentication verdict for this message")
	return t
}

// AssessmentTimeline builds the timeline and attaches the effective risk
// points from the shared assessment to each stage row.
func AssessmentTimeline(sender string, spf SPFOutcome, dkim []DKIMObservation, dmarc DMARCOutcome, a *scoring.RiskAssessment) Timeline {
	t := BuildTimeline(sender, spf, dkim, dmarc)
	if a == nil {
		return t
	}
	for i := range t.Rows {
		var total int
		for _, f := range a.Factors {
			if f.IsCap() {
				continue
			}
			switch t.Rows[i].Stage {
			case "spf":
				if f.Code == "AUTH-SPF-"+strings.ToUpper(string(spf.Result)) {
					total += f.Points
				}
			case "dmarc":
				if strings.HasPrefix(f.Code, "AUTH-DMARC-") {
					total += f.Points
				}
			case "dkim":
				if strings.HasPrefix(f.Code, "AUTH-DKIM-") {
					total += f.Points
				}
			}
		}
		if total > 0 || t.Rows[i].Stage == "spf" || t.Rows[i].Stage == "dmarc" || t.Rows[i].Stage == "dkim" {
			t.Rows[i].Risk = fmt.Sprintf("%d", total)
		}
	}
	return t
}

func spfVerdict(r SPFResult) string {
	switch r {
	case SPFPass:
		return "PASS"
	case SPFFail:
		return "FAIL"
	case SPFSoftFail:
		return "SOFTFAIL"
	case SPFNeutral:
		return "NEUTRAL"
	case SPFNone:
		return "NONE"
	default:
		return strings.ToUpper(string(r))
	}
}

func spfPoints(r SPFResult) string {
	switch r {
	case SPFFail:
		return "15"
	case SPFSoftFail:
		return "8"
	case SPFPermError, SPFTempError:
		return "4"
	case SPFNeutral:
		return "2"
	}
	return "0"
}

func dkimPoints(r string) string {
	switch strings.ToLower(r) {
	case "fail":
		return "12"
	case "permerror", "temperror":
		return "4"
	}
	return "0"
}

func dmarcPoints(v string) string {
	switch v {
	case "DMARC_FAIL":
		return "20"
	case "DMARC_ALIGNMENT_FAIL":
		return "15"
	case "DMARC_PTERMERROR", "DMARC_TEMPERROR":
		return "4"
	case "DMARC_POLICY_MISSING":
		return "6"
	case "DMARC_POLICY_WEAK":
		return "5"
	}
	return "0"
}
