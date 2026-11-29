package auth

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"osintmap/internal/defang"
	"osintmap/internal/scoring"
)

// DKIMAuthInput is the part of a DKIM verification result that DMARC needs.
// It is an alias so callers can pass the verifier observations directly; DKIM
// itself is verified by the existing internal/email engine and is never
// reimplemented here.
type DKIMAuthInput = DKIMObservation

// DMARCInput combines the independently evaluated SPF result with the
// existing DKIM verifier output and the RFC 5322 From domain.
type DMARCInput struct {
	FromDomain string
	SPF        SPFOutcome
	DKIM       []DKIMAuthInput
}

// DMARCOutcome is one per-message DMARC verdict plus the domain's published
// policy posture. Verdict is one of DMARC_PASS, DMARC_FAIL,
// DMARC_ALIGNMENT_FAIL, DMARC_POLICY_MISSING, DMARC_POLICY_WEAK, DMARC_PTERMERROR
// or DMARC_TEMPERROR. Record and Explanation are defanged.
type DMARCOutcome struct {
	Result      string `json:"result"` // pass | fail | none | permerror | temperror
	Verdict     string `json:"verdict"`
	Policy      string `json:"policy"` // none | quarantine | reject | missing | invalid
	Domain      string `json:"domain"` // defanged
	Record      string `json:"record,omitempty"`
	ADKIM       string `json:"adkim,omitempty"`
	ASPF        string `json:"aspf,omitempty"`
	PCT         int    `json:"pct,omitempty"`
	SPFAligned  bool   `json:"spf_aligned"`
	DKIMAligned bool   `json:"dkim_aligned"`
	Explanation string `json:"explanation"`
	DNSQueries  int    `json:"dns_queries"`
}

// EvaluateDMARC fetches `_dmarc.<from>` and evaluates policy, SPF and DKIM
// alignment for one message. It performs no network access unless a Resolver
// is injected.
func EvaluateDMARC(ctx context.Context, in DMARCInput, r Resolver) DMARCOutcome {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	from := normalizeDomain(in.FromDomain)
	out := DMARCOutcome{Domain: defang.Domain(from), Verdict: "DMARC_NONE", Explanation: "DMARC was not evaluated"}
	if r == nil || from == "" {
		out.Result = "none"
		out.Policy = "missing"
		out.Verdict = "DMARC_POLICY_MISSING"
		out.Explanation = "no From domain or resolver was available for DMARC"
		return out
	}
	if err := ctx.Err(); err != nil {
		out.Result, out.Verdict, out.Explanation = "temperror", "DMARC_TEMPERROR", "DMARC evaluation stopped: "+err.Error()
		return out
	}
	txt, err := r.LookupTXT(ctx, "_dmarc."+from)
	if err != nil {
		out.Result, out.Verdict = "temperror", "DMARC_TEMPERROR"
		out.Explanation = "DMARC DNS lookup failed: " + err.Error()
		return out
	}
	out.DNSQueries = 1
	var records []string
	for _, t := range txt {
		clean := strings.Join(strings.Fields(t), " ")
		if strings.HasPrefix(strings.ToLower(clean), "v=dmarc1") {
			records = append(records, clean)
		}
	}
	if len(records) == 0 {
		out.Result, out.Policy, out.Verdict = "none", "missing", "DMARC_POLICY_MISSING"
		out.Explanation = "the From domain publishes no DMARC policy"
		return out
	}
	if len(records) > 1 {
		out.Result, out.Policy, out.Verdict = "permerror", "invalid", "DMARC_PTERMERROR"
		out.Explanation = "multiple DMARC records published; RFC 7489 requires exactly one"
		return out
	}
	out.Record = defang.Text(records[0])
	tags := parseDMARC(records[0])
	// BUG-013: p= is mandatory for the organisational domain. RFC 7489 does
	// not allow sp= to stand in for it, and sp= applies only to subdomains.
	policy := tags["p"]
	switch policy {
	case "none", "quarantine", "reject":
		out.Policy = policy
	default:
		out.Result, out.Policy, out.Verdict = "permerror", "invalid", "DMARC_PTERMERROR"
		out.Explanation = "the DMARC policy tag p= is missing or invalid"
		return out
	}
	out.ADKIM, out.ASPF = tags["adkim"], tags["aspf"]
	out.PCT = 100
	if v := tags["pct"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 100 {
			out.PCT = n
		}
	}

	strictDKIM := out.ADKIM == "s"
	strictSPF := out.ASPF == "s"
	out.SPFAligned = in.SPF.Result == SPFPass && Aligned(from, in.SPF.Domain, strictSPF)
	for _, d := range in.DKIM {
		if !strings.EqualFold(d.Result, "pass") {
			continue
		}
		if Aligned(from, d.Domain, strictDKIM) || (!strictDKIM && d.AlignedWithFrom) {
			out.DKIMAligned = true
			break
		}
	}

	switch {
	case out.SPFAligned || out.DKIMAligned:
		out.Result, out.Verdict = "pass", "DMARC_PASS"
		out.Explanation = fmt.Sprintf("the From domain is authenticated by %s with alignment", alignedMethods(out))
	case in.SPF.Result == SPFPass || dkimPass(in.DKIM):
		out.Result, out.Verdict = "fail", "DMARC_ALIGNMENT_FAIL"
		out.Explanation = "SPF or DKIM passed but neither aligned with the From domain"
	default:
		out.Result, out.Verdict = "fail", "DMARC_FAIL"
		out.Explanation = "the From domain was not authenticated by aligned SPF or DKIM"
	}
	return out
}

func dkimPass(in []DKIMAuthInput) bool {
	for _, d := range in {
		if strings.EqualFold(d.Result, "pass") {
			return true
		}
	}
	return false
}

func alignedMethods(o DMARCOutcome) string {
	switch {
	case o.SPFAligned && o.DKIMAligned:
		return "SPF and DKIM"
	case o.SPFAligned:
		return "SPF"
	default:
		return "DKIM"
	}
}

// parseDMARC splits on the RFC 7489 tag terminator, not on whitespace.
// Both "v=DMARC1; p=reject" and the common compact form
// "v=DMARC1;p=reject" are valid DNS records; strings.Fields cannot
// separate the latter and used to make every compact record invalid.
func parseDMARC(record string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.ToLower(strings.TrimSpace(kv[1]))
		if k == "" || k == "v" {
			continue
		}
		if _, dup := tags[k]; !dup {
			tags[k] = v
		}
	}
	return tags
}

// RiskFactors converts the outcome into shared-scoring RiskFactors. A message
// verdict and a domain policy posture can both fire, so a weak policy remains
// visible even when the message passes DMARC.
func (o DMARCOutcome) RiskFactors() []scoring.RiskFactor {
	var out []scoring.RiskFactor
	add := func(code string, points int, sev scoring.Severity, conf scoring.Confidence, text, explanation, source, value string) {
		if explanation == "" {
			explanation = text + " for " + o.Domain
		}
		out = append(out, scoring.RiskFactor{
			Code: code, Category: "Authentication",
			RawPoints: points, Points: points,
			Severity: sev, Confidence: conf,
			Text: text, Explanation: explanation,
			Evidence: []scoring.Evidence{
				scoring.NewEvidence("dns", "dns:TXT:_dmarc."+o.Domain, value),
				scoring.NewEvidence("auth", source, text),
			},
		})
	}
	switch o.Verdict {
	case "DMARC_PASS":
		add("AUTH-DMARC-PASS", 0, scoring.SeverityInfo, scoring.ConfidenceHigh, "DMARC pass", o.Explanation, "header:Authentication-Results", "dmarc=pass")
	case "DMARC_FAIL":
		add("AUTH-DMARC-FAIL", 20, scoring.SeverityHigh, scoring.ConfidenceHigh, "DMARC failed", "the From domain was not authenticated by SPF or DKIM with alignment: "+o.Explanation, "header:Authentication-Results", "dmarc=fail")
	case "DMARC_ALIGNMENT_FAIL":
		add("AUTH-DMARC-ALIGNMENT-FAIL", 15, scoring.SeverityHigh, scoring.ConfidenceHigh, "DMARC alignment failure", o.Explanation, "header:Authentication-Results", "dmarc=alignfail")
	case "DMARC_PTERMERROR", "DMARC_TEMPERROR":
		add("AUTH-"+strings.ToUpper(o.Verdict), 4, scoring.SeverityLow, scoring.ConfidenceMedium, "DMARC "+o.Result, o.Explanation, "dns:TXT", o.Result)
	}
	switch {
	case o.Policy == "missing":
		add("AUTH-DMARC-POLICY-MISSING", 6, scoring.SeverityLow, scoring.ConfidenceHigh, "DMARC policy missing", "the From domain publishes no DMARC record; receivers have no policy to enforce", "dns:TXT:_dmarc."+o.Domain, "no record")
	case o.Policy == "none" || o.PCT < 100:
		add("AUTH-DMARC-POLICY-WEAK", 5, scoring.SeverityLow, scoring.ConfidenceHigh, "DMARC policy weak", fmt.Sprintf("p=%s pct=%d does not reject unauthenticated mail", o.Policy, o.PCT), "dns:TXT:_dmarc."+o.Domain, o.Record)
	case o.Policy == "quarantine" || o.Policy == "reject":
		add("AUTH-DMARC-POLICY-ENFORCED", 0, scoring.SeverityInfo, scoring.ConfidenceHigh, "DMARC policy enforced", "the domain publishes an enforcing DMARC policy", "dns:TXT:_dmarc."+o.Domain, o.Record)
	}
	return out
}
