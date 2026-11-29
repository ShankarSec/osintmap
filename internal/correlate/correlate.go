// Package correlate turns findings from separate modules (email authentication,
// leaks, look-alikes, takeover, exposure, registration) into a small number of
// explainable risk narratives. It is pure analysis of an existing snapshot: no
// network access, no change to the numeric score, deterministic output.
//
// Design rules:
//   - A correlation needs facts from at least two independent observations.
//   - Confidence reflects how well the facts support the story (not impact).
//   - Missing or failed collection is never treated as a clean result: the
//     snapshot's incomplete sources are listed as a caveat on every output.
package correlate

import (
	"fmt"
	"sort"
	"strings"

	"osintmap/internal/model"
)

func sevRank(s string) int {
	switch s {
	case model.SevHigh:
		return 3
	case model.SevMedium:
		return 2
	case model.SevLow:
		return 1
	}
	return 0
}

// Run evaluates every rule against the snapshot and returns the correlations
// ordered by severity, then rule, then basis, with stable IDs C001, C002, ...
func Run(s *model.Snapshot) []model.Correlation {
	if s == nil {
		return nil
	}
	var out []model.Correlation
	for _, rule := range []func(*model.Snapshot) []model.Correlation{
		ruleLeakWeakMail, ruleLookalikeMail, ruleTakeoverSensitive, ruleLeakExposedLogin, ruleExpiredDomain,
	} {
		out = append(out, rule(s)...)
	}
	cav := completenessCaveat(s)
	for i := range out {
		if cav != "" {
			out[i].Caveats = append(out[i].Caveats, cav)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := sevRank(out[i].Severity), sevRank(out[j].Severity); a != b {
			return a > b
		}
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return strings.Join(out[i].Basis, "|") < strings.Join(out[j].Basis, "|")
	})
	for i := range out {
		out[i].ID = fmt.Sprintf("C%03d", i+1)
	}
	return out
}

func completenessCaveat(s *model.Snapshot) string {
	var bad []string
	for _, r := range s.Sources {
		if r.Error != "" || r.Partial {
			bad = append(bad, r.Name)
		}
	}
	if s.Leaks != nil {
		for _, p := range s.Leaks.Providers {
			if p.Status == "error" || p.Status == "rate-limited" {
				bad = append(bad, "leaks:"+p.Name)
			}
		}
	}
	if len(bad) == 0 {
		return ""
	}
	sort.Strings(bad)
	return "Collection was incomplete (" + strings.Join(bad, ", ") + "): the absence of other correlations is not evidence that nothing is wrong."
}

func evidenceOf(fs ...model.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		for _, e := range f.Evidence {
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	sort.Strings(out)
	return out
}

func keys(fs []model.Finding) []string {
	var k []string
	for _, f := range fs {
		k = append(k, f.Key())
	}
	sort.Strings(k)
	return k
}

func weakMailAuth(s *model.Snapshot) []model.Finding {
	var out []model.Finding
	for _, f := range s.Findings {
		if f.Category == "email-auth" && sevRank(f.Severity) >= 1 && !strings.Contains(f.Title, "could not be evaluated") {
			out = append(out, f)
		}
	}
	return out
}

func leakFindings(s *model.Snapshot) []model.Finding {
	var out []model.Finding
	for _, f := range s.Findings {
		if f.Category == "leaks" && sevRank(f.Severity) >= 2 {
			out = append(out, f)
		}
	}
	return out
}

func maxSev(fs []model.Finding) string {
	best := ""
	for _, f := range fs {
		if sevRank(f.Severity) > sevRank(best) {
			best = f.Severity
		}
	}
	return best
}

// R1: exposed credentials + weak mail authentication.
func ruleLeakWeakMail(s *model.Snapshot) []model.Correlation {
	leaks, weak := leakFindings(s), weakMailAuth(s)
	if len(leaks) == 0 || len(weak) == 0 {
		return nil
	}
	sev := model.SevMedium
	if sevRank(maxSev(weak)) >= 2 && sevRank(maxSev(leaks)) >= 3 {
		sev = model.SevHigh
	}
	return []model.Correlation{{
		Rule: "leak-plus-weak-mail-auth", Severity: sev, Confidence: "medium",
		Title: "Exposed credentials and weak mail authentication reinforce each other",
		Narrative: "Credentials or accounts tied to this domain appear in third-party leak data, and the domain's mail " +
			"authentication is weak. Leaked identities make targeted phishing and business-email-compromise attempts more " +
			"convincing, and weak SPF/DMARC makes mail forged in the domain's name more likely to be delivered.",
		Basis:    append(keys(leaks), keys(weak)...),
		Evidence: evidenceOf(append(append([]model.Finding{}, leaks...), weak...)...),
		Caveats: []string{"The facts are independent observations; no link between a specific leaked account and a specific attack was observed.",
			"Leak data may be old and does not prove the credentials still work."},
		Frameworks: union(byCategory["leaks"], byCategory["email-auth"]),
	}}
}

// R2: registered, un-owned look-alike that can handle mail.
func ruleLookalikeMail(s *model.Snapshot) []model.Correlation {
	if s.Lookalikes == nil {
		return nil
	}
	var doms []string
	var ev []string
	fresh := false
	for _, c := range s.Lookalikes.Candidates {
		if !c.Registered || c.LikelyOwned || len(c.MX) == 0 || (c.Level != "high" && c.Level != "medium") {
			continue
		}
		doms = append(doms, c.Domain)
		fresh = fresh || c.FreshCert
		ev = append(ev, c.Evidence...)
	}
	if len(doms) == 0 {
		return nil
	}
	sort.Strings(doms)
	sort.Strings(ev)
	sev, conf := model.SevMedium, "medium"
	if fresh {
		sev = model.SevHigh
	}
	cav := []string{"Similar spelling and an MX record do not prove malicious intent: defensive or unrelated registrations look the same."}
	if s.Lookalikes.ResolverRewritesNXDOMAIN {
		conf = "low"
		cav = append(cav, "The DNS resolver rewrites NXDOMAIN answers, so these 'registered' results are unreliable.")
	}
	basis := make([]string, len(doms))
	for i, d := range doms {
		basis[i] = "lookalike:" + d
	}
	return []model.Correlation{{
		Rule: "lookalike-can-send-mail", Severity: sev, Confidence: conf,
		Title: fmt.Sprintf("%d look-alike domain(s) are set up to handle e-mail", len(doms)),
		Narrative: "Registered look-alike domains that are not recognised as the target's own have mail servers configured" +
			map[bool]string{true: " and recently issued certificates", false: ""}[fresh] +
			". DMARC on the real domain does not protect against mail sent from a different, similar-looking domain, so " +
			"these are the candidates to check first for impersonation of the organisation.",
		Basis: basis, Evidence: ev, Caveats: cav,
		Frameworks: union(byCategory["lookalike"]),
	}}
}

// R3: confirmed takeover on a host that also looks like a login/access host.
func ruleTakeoverSensitive(s *model.Snapshot) []model.Correlation {
	sens := map[string]model.Finding{}
	for _, f := range s.Findings {
		if f.Category == "exposure" && strings.Contains(f.Title, "Sensitive-sounding host") {
			sens[f.Asset] = f
		}
	}
	var out []model.Correlation
	for _, f := range s.Findings {
		if f.Category != "takeover" || sevRank(f.Severity) < 2 {
			continue
		}
		x, ok := sens[f.Asset]
		if !ok {
			continue
		}
		conf := "low"
		if f.Severity == model.SevHigh {
			conf = "medium"
		}
		out = append(out, model.Correlation{
			Rule: "takeover-on-sensitive-host", Severity: f.Severity, Confidence: conf,
			Title: "Possible takeover of a sensitive-sounding host: " + f.Asset,
			Narrative: "This host has a dangling or unclaimed third-party target and its name suggests login, access or " +
				"administration. Whoever claims the target could serve content on a trusted subdomain, which helps " +
				"credential theft and cookie scoping attacks.",
			Basis: keys([]model.Finding{f, x}), Evidence: evidenceOf(f, x),
			Caveats: []string{"Host purpose is guessed from its name only.",
				"A takeover is only possible if the provider still allows claiming the target; confirm manually."},
			Frameworks: union(byCategory["takeover"], byCategory["exposure"]),
		})
	}
	return out
}

// R4: exposed credentials + publicly resolvable access-style hosts.
func ruleLeakExposedLogin(s *model.Snapshot) []model.Correlation {
	leaks := leakFindings(s)
	var hosts []model.Finding
	for _, f := range s.Findings {
		if f.Category == "exposure" && strings.Contains(f.Title, "Sensitive-sounding host") {
			hosts = append(hosts, f)
		}
	}
	if len(leaks) == 0 || len(hosts) == 0 {
		return nil
	}
	all := append(append([]model.Finding{}, leaks...), hosts...)
	return []model.Correlation{{
		Rule: "leak-plus-exposed-access-host", Severity: model.SevMedium, Confidence: "low",
		Title: "Leaked credentials and publicly resolvable access-style hosts",
		Narrative: "Leak data mentions this organisation and several hosts whose names suggest remote access, login or " +
			"administration are publicly resolvable. If leaked passwords are reused, those hosts are where an attacker " +
			"would try them. Check that they enforce MFA and rate limiting.",
		Basis: keys(all), Evidence: evidenceOf(all...),
		Caveats: []string{"Host purpose is guessed from names; osintmap does not test the hosts or the credentials.",
			"Leak data may be old."},
		Frameworks: union(byCategory["leaks"], byCategory["exposure"]),
	}}
}

// R5: expired or nearly expired registration while the domain runs mail.
func ruleExpiredDomain(s *model.Snapshot) []model.Correlation {
	var reg []model.Finding
	for _, f := range s.Findings {
		if f.Category == "registration" && strings.Contains(f.Title, "expire") && sevRank(f.Severity) >= 2 {
			reg = append(reg, f)
		}
	}
	hasMail := false
	for _, m := range s.Apex.MX {
		if len(strings.Fields(m)) >= 2 {
			hasMail = true
		}
	}
	if len(reg) == 0 || !hasMail {
		return nil
	}
	return []model.Correlation{{
		Rule: "expiring-domain-with-mail", Severity: maxSev(reg), Confidence: "medium",
		Title: "Registration is about to lapse while the domain handles e-mail",
		Narrative: "The domain's RDAP expiry date is close or already passed and MX records show it is used for mail. A lapse " +
			"interrupts mail and, once released, lets another party register the name and receive mail addressed to it.",
		Basis: keys(reg), Evidence: evidenceOf(reg...),
		Caveats:    []string{"RDAP dates can be stale or redacted; verify with the registrar."},
		Frameworks: union(byCategory["registration"], byCategory["email-auth"]),
	}}
}
