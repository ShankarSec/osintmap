package auth

import (
	"strings"

	"osintmap/internal/defang"
	"osintmap/internal/scoring"
)

// DKIMObservation is the existing DKIM verifier's result re-expressed in the
// auth package. No signature verification happens here: this only interprets
// what internal/email.VerifyDKIM already decided, so DKIM logic is never
// duplicated.
type DKIMObservation struct {
	Domain          string
	Selector        string
	Algorithm       string
	Result          string
	Reason          string
	AlignedWithFrom bool
}

// Engine returns a scoring.Engine from the shared framework. It is not a new
// scoring system: the same Engine, RiskFactor and RiskAssessment types used by
// email, domain, look-alike, priority and relation are reused here.
func Engine() *scoring.Engine {
	return scoring.NewEngine(scoring.EngineConfig{
		Name:     "auth-risk",
		Order:    []string{"Authentication"},
		Caps:     map[string]int{"Authentication": 40},
		MaxScore: 100,
		Sort:     scoring.SortPoints,
	})
}

// Assess emits every authentication finding through the shared framework.
func Assess(subject scoring.Subject, spf SPFOutcome, dmarc DMARCOutcome, dkim []DKIMObservation) *scoring.RiskAssessment {
	e := Engine()
	e.Add(spf.RiskFactor())
	for _, f := range dmarc.RiskFactors() {
		e.Add(f)
	}
	for _, d := range dkim {
		e.Add(dkimFactor(d))
	}
	a := e.Assessment()
	a.Subject = subject
	a.Confidence, a.ConfidenceScore = scoring.MergeConfidence(a.Factors)
	a.Explanation = scoring.BuildExplanation(a)
	return &a
}

// dkimFactor interprets an existing DKIM result. The mapping is deliberately
// conservative: only an explicit reason supports a tamper code.
func dkimFactor(d DKIMObservation) scoring.RiskFactor {
	domain := defang.Domain(d.Domain)
	selector := defang.Text(d.Selector)
	reason := defang.Text(d.Reason)
	evidence := []scoring.Evidence{
		scoring.NewEvidence("dns", "dns:TXT:"+selector+"._domainkey."+domain, reason),
		scoring.NewEvidence("auth", "header:DKIM-Signature", defang.Text(d.Algorithm)),
	}
	code, points, sev, conf, text, explanation := dkimVerdict(d, domain)
	return scoring.RiskFactor{
		Code: code, Category: "Authentication",
		RawPoints: points, Points: points,
		Severity: sev, Confidence: conf,
		Text: text, Explanation: explanation,
		Evidence: evidence,
	}
}

func dkimVerdict(d DKIMObservation, dom string) (string, int, scoring.Severity, scoring.Confidence, string, string) {
	r := strings.ToLower(strings.TrimSpace(d.Result))
	reason := strings.ToLower(d.Reason)
	switch {
	case r == "pass":
		return "AUTH-DKIM-PASS", 0, scoring.SeverityInfo, scoring.ConfidenceHigh,
			"DKIM pass", "the existing DKIM verifier confirmed the signature for " + dom
	case r == "temperror":
		return "AUTH-DKIM-TEMPERROR", 4, scoring.SeverityLow, scoring.ConfidenceMedium,
			"DKIM temperror", "DKIM verification hit a transient error: " + d.Reason
	case strings.Contains(reason, "body") && r == "fail" && !strings.Contains(reason, "body length tag"):
		// BUG-016: an oversized l= tag is a malformed signature, not evidence
		// that the message body was modified after signing.
		return "AUTH-DKIM-BODY-TAMPER", 20, scoring.SeverityHigh, scoring.ConfidenceHigh,
			"DKIM body tampering", "the signed body hash no longer matches the message body for " + dom
	case strings.Contains(reason, "header") && r == "fail":
		return "AUTH-DKIM-HEADER-TAMPER", 20, scoring.SeverityHigh, scoring.ConfidenceHigh,
			"DKIM header tampering", "a signed header was modified after signing for " + dom
	case strings.Contains(reason, "hash") && r == "fail":
		return "AUTH-DKIM-HASH-MISMATCH", 20, scoring.SeverityHigh, scoring.ConfidenceHigh,
			"DKIM hash mismatch", "the signature hash did not verify for " + dom
	case r == "fail":
		return "AUTH-DKIM-INVALID-SIGNATURE", 12, scoring.SeverityMedium, scoring.ConfidenceHigh,
			"DKIM invalid signature", "the existing DKIM verifier rejected the signature for " + dom
	case strings.Contains(reason, "selector"):
		return "AUTH-DKIM-MISSING-SELECTOR", 8, scoring.SeverityLow, scoring.ConfidenceMedium,
			"DKIM selector missing", "the signing selector is missing: " + d.Reason
	case r == "permerror":
		return "AUTH-DKIM-MISSING-KEY", 8, scoring.SeverityLow, scoring.ConfidenceMedium,
			"DKIM key missing", "the public key could not be used: " + d.Reason
	default:
		return "AUTH-DKIM-" + strings.ToUpper(r), 0, scoring.SeverityInfo, scoring.ConfidenceUnknown,
			"DKIM " + r, "the existing DKIM verifier reported an unclassified result"
	}
}
