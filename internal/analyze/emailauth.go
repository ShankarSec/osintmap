package analyze

import (
	"strconv"
	"strings"

	"osintmap/internal/model"
)

// spfPolicy is what the closing "all" mechanism (or a redirect) says.
type spfPolicy struct {
	hasAll   bool
	qual     byte // '+', '-', '~' or '?'
	redirect bool
}

// parseSPF reads a v=spf1 record term by term. Matching terms (not
// substrings) avoids mistaking include:spf.smallbiz.example for "all", and
// recognises redirect= as a complete policy.
func parseSPF(rec string) spfPolicy {
	var p spfPolicy
	terms := strings.Fields(strings.ToLower(rec))
	for i, t := range terms {
		if i == 0 { // v=spf1
			continue
		}
		if strings.HasPrefix(t, "redirect=") {
			p.redirect = true
			continue
		}
		q := byte('+')
		if t != "" && strings.IndexByte("+-~?", t[0]) >= 0 {
			q, t = t[0], t[1:]
		}
		if t == "all" {
			p.hasAll, p.qual = true, q
			break // terms after "all" are never evaluated
		}
	}
	return p
}

// parseDMARC splits a DMARC record into lower-cased tag=value pairs, so that
// "sp=none" can never be mistaken for "p=none" and tag order does not matter.
func parseDMARC(rec string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(rec, ";") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		if _, dup := tags[k]; !dup {
			tags[k] = strings.ToLower(strings.TrimSpace(kv[1]))
		}
	}
	return tags
}

func emailAuthFindings(b *builder, ap model.Apex, d string, hasMail bool) {
	// ---- SPF
	switch {
	case ap.TXTFailed:
		b.add(model.SevInfo, "email-auth", d, "SPF could not be evaluated",
			"The TXT lookup for the root domain kept failing (timeout or server failure, also after retries and a TCP retry), so SPF was not judged either way. Domains with many TXT records produce large answers that some networks block.",
			"Scan again; if it persists, set dns_server in the config to a resolver that allows DNS over TCP.", ap.Evidence)
	case len(ap.SPF) == 0:
		sev := model.SevLow
		if hasMail || ap.MXFailed {
			sev = model.SevMedium
		}
		b.add(sev, "email-auth", d, "No SPF record",
			"Without SPF anyone can send mail that claims to be from this domain and receivers cannot tell it is forged.",
			`Publish a TXT record such as "v=spf1 include:<your mail provider> -all" (or "v=spf1 -all" if the domain sends no mail).`, ap.Evidence)
	case len(ap.SPF) > 1:
		b.add(model.SevMedium, "email-auth", d, "Multiple SPF records",
			"More than one v=spf1 record exists, which makes SPF evaluation fail (permerror).",
			"Merge everything into a single SPF record.", ap.Evidence)
	default:
		p := parseSPF(ap.SPF[0])
		switch {
		case p.hasAll && p.qual == '+':
			b.add(model.SevHigh, "email-auth", d, "SPF allows every sender (+all)",
				"The SPF record ends in +all (or a bare all), which authorises the entire internet to send mail as this domain.",
				"Change the ending to -all (or ~all while testing).", ap.Evidence)
		case p.hasAll && p.qual == '?':
			b.add(model.SevMedium, "email-auth", d, "SPF is neutral (?all)",
				"A neutral SPF policy gives receivers no guidance, so forged mail is not rejected.",
				"Use -all (or ~all while testing).", ap.Evidence)
		case !p.hasAll && !p.redirect:
			b.add(model.SevMedium, "email-auth", d, "SPF record has no 'all' mechanism",
				"Without a closing all mechanism (or a redirect=) the policy is incomplete.", "End the record with -all.", ap.Evidence)
		case p.hasAll && p.qual == '~':
			b.add(model.SevInfo, "email-auth", d, "SPF uses soft-fail (~all)",
				"Soft-fail is common, but -all gives stronger protection once mail flows are known.", "", ap.Evidence)
		}
	}

	// ---- DMARC
	switch {
	case ap.DMARCFailed:
		b.add(model.SevInfo, "email-auth", d, "DMARC could not be evaluated",
			"The lookup for _dmarc."+d+" kept failing, so DMARC was not judged either way.",
			"Scan again or set dns_server in the config.", ap.Evidence)
	case ap.DMARC == "":
		sev := model.SevLow
		if hasMail || ap.MXFailed {
			sev = model.SevMedium
		}
		b.add(sev, "email-auth", d, "No DMARC record",
			"Without DMARC, receivers have no policy for mail that fails SPF/DKIM and you get no abuse reports.",
			`Publish a TXT record at _dmarc.`+d+` such as "v=DMARC1; p=none; rua=mailto:dmarc@`+d+`" and tighten to quarantine/reject.`, ap.Evidence)
	case ap.DMARCRecords > 1:
		b.add(model.SevMedium, "email-auth", d, "Multiple DMARC records",
			"More than one v=DMARC1 record is published; receivers must then ignore DMARC entirely (RFC 7489 6.6.3).",
			"Keep exactly one DMARC record.", ap.Evidence)
	default:
		t := parseDMARC(ap.DMARC)
		switch pol := t["p"]; pol {
		case "none":
			b.add(model.SevLow, "email-auth", d, "DMARC policy is p=none",
				"DMARC is monitoring only; spoofed mail is still delivered.",
				"After reviewing reports, move to p=quarantine and then p=reject.", ap.Evidence)
		case "quarantine", "reject":
			if pct, err := strconv.Atoi(t["pct"]); err == nil && pct >= 0 && pct < 100 {
				b.add(model.SevLow, "email-auth", d, "DMARC enforcement covers only part of the mail",
					"pct="+strconv.Itoa(pct)+" means the policy is applied to only that share of failing messages.",
					"Raise pct to 100 once reports look clean.", ap.Evidence)
			}
			if t["sp"] == "none" {
				b.add(model.SevLow, "email-auth", d, "DMARC subdomain policy is sp=none",
					"The domain policy is enforced, but sp=none leaves every subdomain open to spoofing.",
					"Remove sp= or set it to quarantine/reject.", ap.Evidence)
			}
		default:
			b.add(model.SevMedium, "email-auth", d, "DMARC record has no valid policy",
				"The DMARC record has no p=none|quarantine|reject tag, so receivers treat it as invalid.",
				"Publish a valid record such as v=DMARC1; p=quarantine; rua=mailto:dmarc@"+d, ap.Evidence)
		}
	}
}
