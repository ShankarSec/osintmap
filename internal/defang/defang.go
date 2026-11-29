// Package defang makes indicators safe to display: URLs, domains and IPs
// that came from untrusted data are rewritten so they can neither be clicked
// nor auto-linked by mail clients, terminals, browsers or office suites.
//
//	https://evil.example/login  ->  hxxps[:]//evil[.]example/login
//	evil.example                ->  evil[.]example
//	203.0.113.7                 ->  203[.]0[.]113[.]7
package defang

import (
	"regexp"
	"strings"
)

// Domain defangs a bare host name, e-mail address or IP address.
func Domain(s string) string {
	s = strings.ReplaceAll(s, "[.]", ".") // idempotent
	s = strings.ReplaceAll(s, "[@]", "@")
	s = strings.ReplaceAll(s, ".", "[.]")
	return strings.ReplaceAll(s, "@", "[@]")
}

// URL defangs a full URL (or anything that looks like one).
func URL(s string) string {
	s = Refang(s)
	// every scheme occurrence, not only the leading one (nested redirect URLs)
	s = schemeRe.ReplaceAllStringFunc(s, func(m string) string {
		switch strings.ToLower(m) {
		case "https://":
			return "hxxps[:]//"
		case "http://":
			return "hxxp[:]//"
		}
		return "fxp[:]//"
	})
	// every dot, not only the host's: the query string may carry a second URL
	s = strings.ReplaceAll(s, ".", "[.]")
	return strings.ReplaceAll(s, "@", "[@]")
}

// Refang reverses the notation (used only to compare / deduplicate).
func Refang(s string) string {
	r := strings.NewReplacer("hxxps[:]//", "https://", "hxxp[:]//", "http://", "fxp[:]//", "ftp://", "[.]", ".", "[@]", "@", "[:]", ":")
	return r.Replace(s)
}

var (
	urlRe    = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s<>"'()\[\]{}\\^|` + "`" + `]+`)
	schemeRe = regexp.MustCompile(`(?i)(?:https?|ftp)://`)
	ipRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]{2,})\b`)
)

// Text defangs every URL, IP address and domain-looking token inside free
// text. It is the last line of defence for strings we do not control
// (subjects, display names, notes from third-party APIs).
func Text(s string) string {
	if s == "" {
		return s
	}
	s = urlRe.ReplaceAllStringFunc(s, URL)
	s = ipRe.ReplaceAllStringFunc(s, Domain)
	return domainRe.ReplaceAllStringFunc(s, Domain)
}

// IsDefanged reports whether s contains no live (clickable) URL scheme.
func IsDefanged(s string) bool { return !urlRe.MatchString(s) }

// ExtractURLs returns every http(s)/ftp URL found in text, trimmed of
// trailing punctuation, de-duplicated, in order of first appearance.
func ExtractURLs(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range urlRe.FindAllString(text, -1) {
		m = strings.TrimRight(m, ".,;:!?'\"")
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}
