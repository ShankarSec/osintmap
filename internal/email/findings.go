package email

import (
	"sort"
	"strings"

	"osintmap/internal/defang"
)

// ruleMeta describes one detection rule. `match` is a case-sensitive substring
// of the (already defanged) score reason text; the first matching entry wins.
// Confidence is deliberately conservative: a receiver-reported auth result is
// evidence, not proof; a cryptographic check or a directly observed header
// mismatch is stronger; heuristics about names are weaker.
type ruleMeta struct {
	match          string
	id             string
	group          string
	severity       string
	confidence     string
	explanation    string
	recommendation string
}

var ruleCatalog = []ruleMeta{
	// Authentication — receiver-reported results are medium confidence; our own
	// DKIM verification is high confidence.
	{"DKIM signature by", "EMAIL-AUTH-001", "authentication", "medium", "high", "A DKIM signature was verified cryptographically against the public key published in DNS.", "Check that the signing domain aligns with the From domain and investigate why the signature failed."},
	{"DKIM failed according", "EMAIL-AUTH-002", "authentication", "medium", "medium", "The receiving server reported a DKIM failure; the raw Authentication-Results header is the evidence.", "Treat as evidence, not proof: compare with your own DKIM verification and the From domain."},
	{"SPF failed", "EMAIL-AUTH-003", "authentication", "medium", "medium", "SPF records do not authorise the connecting server for the envelope domain.", "Check the envelope domain and SPF include chain; do not treat SPF alone as a verdict."},
	{"SPF soft-failed", "EMAIL-AUTH-004", "authentication", "low", "medium", "The SPF record soft-failed, which is ambiguous rather than a hard failure.", "Correlate with DKIM/DMARC and content findings before deciding."},
	{"SPF could not be evaluated", "EMAIL-AUTH-005", "authentication", "low", "medium", "SPF could not be evaluated (temperror/permerror); this may be a DNS problem.", "Recheck DNS; an evaluation error is not evidence of malicious intent."},
	{"DMARC failed", "EMAIL-AUTH-006", "authentication", "high", "medium", "The From domain was not authenticated by SPF or DKIM with alignment.", "Investigate alignment and the domain's DMARC policy; authentication failures alone do not prove phishing."},
	{"valid DKIM signature does not align", "EMAIL-AUTH-007", "authentication", "low", "high", "A valid signature exists but the signing domain does not align with the From domain.", "Check whether a third-party sender is authorised to use the From domain."},
	{"no authentication results", "EMAIL-AUTH-008", "authentication", "low", "medium", "No authentication results and no DKIM signature were present in the message.", "Absence of results is not proof of a spoof; weigh it with identity and content findings."},

	// Identity / spoofing — these compare values observed in the message itself.
	{"no valid From address", "EMAIL-IDENT-001", "identity", "medium", "high", "The From header could not be parsed into a single address.", "Inspect the original headers manually; malformed From headers are common in both spam and broken mailers."},
	{"Return-Path domain differs", "EMAIL-IDENT-002", "identity", "medium", "high", "The envelope sender domain differs from the From domain.", "Check whether a legitimate relay or bulk mail provider explains the difference."},
	{"Reply-To points to a different domain", "EMAIL-IDENT-003", "identity", "medium", "high", "Replies would be sent to a domain other than the apparent sender.", "Verify out of band before responding, especially for payment or credential requests."},
	{"display name contains an e-mail address", "EMAIL-IDENT-004", "identity", "high", "high", "The display name carries a different address than the real From address.", "Treat the display name as untrusted and confirm the sender out of band."},
	{"display name impersonates brand", "EMAIL-IDENT-005", "identity", "high", "medium", "The display name claims a brand that does not own the sending domain.", "Check the sending domain against the brand's official domains out of band."},
	{"is a look-alike", "EMAIL-IDENT-006", "identity", "high", "medium", "The sending domain resembles a protected domain under a known generation technique.", "Confirm the domain character by character; similar names are not automatically malicious."},
	{"embeds the brand name", "EMAIL-IDENT-007", "identity", "medium", "medium", "The sending domain contains a protected brand keyword but is not one of its official domains.", "A brand name in a domain is only a hint; look for content, URL and authentication corroboration."},
	{"sender domain uses internationalised", "EMAIL-IDENT-008", "identity", "low", "high", "The From domain uses punycode/IDN labels.", "Decode the punycode and check for confusables before judging it suspicious."},
	{"replies are redirected to a free mail", "EMAIL-IDENT-009", "identity", "medium", "high", "Replies go to a free mail account while the text asks for payment, urgency or credentials — a classic BEC shape.", "Verify payment or credential requests through a known channel, not by replying."},

	// URL findings.
	{"link text shows a different destination", "EMAIL-URL-001", "url", "high", "high", "Anchor text displays a different host than the actual href.", "Do not follow the link; inspect the href in the original HTML."},
	{"credentials-in-url", "EMAIL-URL-002", "url", "medium", "high", "The URL embeds user information before the host.", "Treat such links as suspicious and avoid sending credentials."},
	{"ip-address-host", "EMAIL-URL-003", "url", "low", "high", "The URL uses a literal IP address as its host.", "Check whether a named host is expected for this sender."},
	{"HTML form posts to", "EMAIL-URL-004", "url", "high", "high", "The HTML contains a form whose action is an external host.", "Forms in mail are a common credential-harvesting vector; do not submit anything."},
	{"url-shortener", "EMAIL-URL-005", "url", "low", "high", "The URL uses a public link shortener, hiding the final destination.", "Resolve the destination safely out of band rather than clicking."},
	{"punycode-host", "EMAIL-URL-006", "url", "medium", "high", "The URL host contains punycode labels, which may hide confusables.", "Decode the punycode and compare with the expected brand domain."},
	{"suspicious-tld", "EMAIL-URL-007", "url", "low", "medium", "The host uses a TLD frequently seen in abuse, which is weak evidence on its own.", "Correlate with other findings; a TLD alone is not proof of maliciousness."},
	{"unusual-port", "EMAIL-URL-008", "url", "low", "high", "The URL uses a port other than the defaults for its scheme.", "Check whether the service legitimately uses that port."},
	{"link to look-alike domain", "EMAIL-URL-009", "url", "high", "medium", "The link host resembles a protected domain.", "Confirm the host character by character; do not visit the link."},
	{"brand-in-domain", "EMAIL-URL-010", "url", "low", "medium", "The link host contains a protected brand keyword without being an official domain.", "Look for corroborating content and authentication findings."},
	{"unicode-host", "EMAIL-URL-011", "url", "medium", "high", "The URL host contains non-ASCII characters.", "Inspect the internationalised domain and its punycode form out of band."},
	{"mixed-script-host", "EMAIL-URL-012", "url", "high", "high", "The URL host mixes characters from more than one script, a common homoglyph technique.", "Compare with the expected domain letter by letter; legitimate multilingual domains exist."},
	{"bidi-control", "EMAIL-URL-013", "url", "high", "high", "The URL contains bidirectional control characters that can reverse its apparent ending.", "Do not rely on how the URL is displayed; inspect the raw characters."},
	{"invisible-character", "EMAIL-URL-014", "url", "medium", "high", "The URL contains invisible format characters that can hide parts of the host.", "Strip the format characters in a safe viewer and re-inspect the raw URL."},
	{"percent-encoded-host", "EMAIL-URL-015", "url", "medium", "high", "Part of the URL host was encoded with percent escapes.", "Decode the host safely and compare it with the expected domain."},
	{"double-encoded-url", "EMAIL-URL-016", "url", "medium", "high", "The URL still contains percent escapes after one bounded decoding pass.", "Repeated encoding is often used to evade filters; inspect all decode steps."},
	{"nested-url", "EMAIL-URL-017", "url", "medium", "high", "The URL contains a second http(s) URL inside it, typical of redirect chains.", "Determine the final destination without clicking the link."},
	{"redirect-parameter", "EMAIL-URL-018", "url", "low", "high", "A query parameter appears to carry a redirect destination.", "Check that the redirect target is an expected host."},
	{"path-traversal", "EMAIL-URL-019", "url", "medium", "high", "The URL path contains encoded or literal parent-directory segments.", "Path traversal in a link may be an attempt to confuse path-based filters."},
	{"encoded-control-character", "EMAIL-URL-020", "url", "medium", "high", "The URL contains percent-encoded control characters.", "Control characters in URLs can split or hide parts of the destination."},

	// Attachments.
	{"executable or script attachment", "EMAIL-ATT-001", "attachment", "high", "high", "The attachment name has an executable or script extension.", "Do not open the attachment; verify its provenance out of band."},
	{"double file extension", "EMAIL-ATT-002", "attachment", "high", "high", "The file name uses two extensions, one of which is executable/script-like.", "Do not open the attachment; check the true type from the SHA-256 in a sandbox."},
	{"right-to-left override", "EMAIL-ATT-003", "attachment", "high", "high", "The file name contains a right-to-left override character that can disguise its extension.", "Inspect the raw file name; do not trust the displayed name."},
	{"macro-enabled Office document", "EMAIL-ATT-004", "attachment", "medium", "high", "The file name uses a macro-enabled Office extension.", "Do not enable macros; verify the document with the supposed sender."},
	{"HTML/script attachment", "EMAIL-ATT-005", "attachment", "high", "high", "The attachment is an HTML or script file, a common credential-harvesting vector.", "Do not open it; inspect the bytes in an isolated viewer if needed."},
	{"file content does not match its name", "EMAIL-ATT-006", "attachment", "high", "high", "The first decoded bytes do not match the claimed extension.", "Do not open the file; the mismatch can hide an executable."},
	{"Content-Type does not match", "EMAIL-ATT-009", "attachment", "medium", "high", "The declared MIME type differs from the type indicated by the first decoded bytes.", "Do not open the attachment; verify its true type from the recorded SHA-256."},
	{"archive attachment", "EMAIL-ATT-007", "attachment", "low", "high", "An archive was attached. OSINTMap never extracts archives, so their contents are unknown.", "Inspect archives only in an isolated environment with resource limits."},
	{"exceeds the", "EMAIL-ATT-008", "attachment", "info", "high", "The attachment exceeded the configured hashing cap and was not hashed.", "Raise the cap deliberately if the indicator is needed; the file was not opened."},

	// Content.
	{"pressure/credential/payment wording", "EMAIL-CONT-001", "content", "low", "medium", "The subject or body contains urgency, credential or payment wording.", "Wording alone is common in legitimate mail; weigh it with other findings."},
	{"MIME parsing stopped early", "EMAIL-CONT-002", "content", "low", "high", "MIME parsing hit a configured budget or malformed structure.", "Some content was not inspected; do not conclude the message is clean."},
	{"no Message-ID header", "EMAIL-CONT-003", "content", "info", "high", "The Message-ID header is absent.", "This is common in automated mail and is weak evidence by itself."},
}

var groupOf = map[string]string{
	"Authentication": "authentication", "Spoofing": "identity",
	"Links": "url", "Attachments": "attachment", "Content": "content",
}

func severityFor(points int) string {
	switch {
	case points >= 25:
		return "high"
	case points >= 12:
		return "medium"
	case points >= 5:
		return "low"
	}
	return "info"
}

// findingEvidence returns up to three defanged indicators mentioned in text.
// The input is already defanged in the analyser; defang.Text is still applied
// as defence in depth so aFinding can never carry a live URL.
func findingEvidence(text string, r *Result) []string {
	var out []string
	seen := map[string]bool{}
	safe := defang.Text(text)
	add := func(v string) {
		if v == "" || seen[v] || len(out) >= 3 {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	// Prefer evidence already collected for this message.
	for _, u := range r.URLs {
		if u.Defanged != "" && strings.Contains(safe, defang.Domain(u.Domain)) {
			add(u.Defanged)
		}
	}
	for _, a := range r.Attachments {
		if a.Name != "" && strings.Contains(safe, a.Name) {
			add(defang.Text(a.Name))
		}
	}
	if len(out) == 0 {
		for _, v := range defang.ExtractURLs(safe) {
			add(defang.URL(v))
		}
	}
	return out
}

func sourceFor(g string, text string, r *Result) string {
	switch g {
	case "authentication":
		return "header:Authentication-Results"
	case "content":
		if strings.Contains(text, "MIME parsing") {
			return "mime:structure"
		}
		return "header:Subject / body:text"
	case "attachment":
		for _, a := range r.Attachments {
			if a.Name != "" && strings.Contains(text, a.Name) {
				return "attachment:" + defang.Text(a.Name)
			}
		}
		return "mime:attachment"
	case "url":
		for _, u := range r.URLs {
			if u.Defanged != "" && strings.Contains(text, defang.Domain(u.Domain)) {
				return "url:" + u.Where
			}
		}
		return "body:html/text"
	}
	return "header:From"
}

// buildFindings converts the raw scoring reasons into structured, explainable
// findings. It does not change the score or the reasons: both representations
// are emitted so old consumers keep working.
func buildFindings(raw []Reason, r *Result) []Finding {
	out := make([]Finding, 0, len(raw))
	for _, reason := range raw {
		text := defang.Text(reason.Text)
		meta := ruleMeta{id: "EMAIL-OTHER-000", group: groupOf[reason.Category], severity: severityFor(reason.Points),
			confidence: "medium", explanation: "Observed while analysing the message.", recommendation: "Review the original message evidence."}
		for _, m := range ruleCatalog {
			if strings.Contains(reason.Text, m.match) {
				meta = m
				break
			}
		}
		f := Finding{
			RuleID:         meta.id,
			Group:          meta.group,
			Category:       reason.Category,
			Finding:        text,
			Severity:       meta.severity,
			Confidence:     meta.confidence,
			Explanation:    meta.explanation,
			Evidence:       findingEvidence(text, r),
			Source:         sourceFor(meta.group, text, r),
			Recommendation: meta.recommendation,
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group < out[j].Group
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}
