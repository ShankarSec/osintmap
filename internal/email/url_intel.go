package email

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"

	"osintmap/internal/defang"
	"osintmap/internal/domain"
)

// URL intelligence is deliberately bounded. A message is untrusted input:
// decoding is capped at a fixed number of rounds, every intermediate value is
// recorded, and nothing is ever fetched. Only defanged values leave this file.

const maxDecodeRounds = 3

var (
	percentSeq   = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	encodedCtl   = regexp.MustCompile(`(?i)%(?:0[0-9a-f]|7f)`)
	traversalRe  = regexp.MustCompile(`(?i)(?:\.\.[\\/]|%2e%2e(?:%2f|%5c|/|\\))`)
	rawHostRe    = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://([^/?#]+)`)
	punyLabelRe  = regexp.MustCompile(`(?i)(?:^|\.)xn--`)
	redirectKeys = map[string]bool{"url": true, "u": true, "r": true, "next": true, "target": true,
		"redirect": true, "redirect_uri": true, "return": true, "return_to": true, "return_url": true,
		"to": true, "link": true, "dest": true, "destination": true, "continue": true}
)

// URLAnalysis is the evidence-preserving interpretation of one raw URL. All
// textual fields are defanged before they are returned.
type URLAnalysis struct {
	RawSHA256            string
	Normalized           string
	OriginalHost         string
	ParsedHost           string
	Path                 string
	Query                string
	Fragment             string
	UnicodeChars         []string
	Scripts              []string
	EncodingObservations []string
	Transformations      []string
	Warnings             []string
	DecodeRounds         int
	Flags                []string // additive obfuscation flags only
}

// scriptOf names the script of a rune. ASCII is ignored so mixed-script
// detection only fires when at least two non-ASCII scripts are present,
// which avoids penalising ordinary internationalised domains.
func scriptOf(r rune) string {
	switch {
	case unicode.In(r, unicode.Cyrillic):
		return "Cyrillic"
	case unicode.In(r, unicode.Greek):
		return "Greek"
	case unicode.In(r, unicode.Han):
		return "Han"
	case unicode.In(r, unicode.Hiragana):
		return "Hiragana"
	case unicode.In(r, unicode.Katakana):
		return "Katakana"
	case unicode.In(r, unicode.Hangul):
		return "Hangul"
	case unicode.In(r, unicode.Arabic):
		return "Arabic"
	case unicode.In(r, unicode.Hebrew):
		return "Hebrew"
	case unicode.In(r, unicode.Devanagari):
		return "Devanagari"
	case unicode.In(r, unicode.Thai):
		return "Thai"
	case unicode.In(r, unicode.Latin):
		return "Latin"
	}
	return ""
}

func isBidiOrInvisible(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0x200B && r <= 0x200F, r == 0xFEFF, r == 0x00AD:
		return true
	}
	return false
}

func flagSet(add *[]string, flag string) {
	for _, f := range *add {
		if f == flag {
			return
		}
	}
	*add = append(*add, flag)
}

// AnalyzeURL records the raw evidence and a bounded decoding trace for one
// extracted URL. It never performs a network request and never mutates raw.
func AnalyzeURL(raw string) URLAnalysis {
	a := URLAnalysis{}
	sum := sha256.Sum256([]byte(raw))
	a.RawSHA256 = hex.EncodeToString(sum[:])

	orig := raw
	if strings.HasPrefix(orig, "//") {
		orig = "http:" + orig
	}

	// ---- bounded decoding --------------------------------------------------
	// Decode before the first parse: Go's url.Parse rejects percent escapes in
	// the host (e.g. http://%65vil%2Ecom/), so parsing first would hide the
	// obfuscation entirely. The original string is still hashed and defanged.
	cur := orig
	for round := 0; round < maxDecodeRounds; round++ {
		next := cur
		if strings.ContainsAny(next, "&#") {
			decoded := html.UnescapeString(next)
			if decoded != next {
				next = decoded
				a.Transformations = append(a.Transformations, fmt.Sprintf("round %d: HTML entity decode", round+1))
			}
		}
		if strings.Contains(next, "%") {
			decoded, derr := url.PathUnescape(next)
			if derr != nil {
				a.Warnings = append(a.Warnings, fmt.Sprintf("round %d: invalid percent encoding (%s)", round+1, derr))
			} else if decoded != next {
				next = decoded
				a.Transformations = append(a.Transformations, fmt.Sprintf("round %d: percent decode", round+1))
				if percentSeq.MatchString(next) {
					a.EncodingObservations = append(a.EncodingObservations, "multiple encoding layers")
					flagSet(&a.Flags, "double-encoded-url")
				}
			}
		}
		if next == cur {
			break
		}
		cur = next
		a.DecodeRounds = round + 1
	}
	if a.DecodeRounds == maxDecodeRounds && percentSeq.MatchString(cur) {
		a.Warnings = append(a.Warnings, "decoding stopped at the bounded limit; encoded content remains")
	}
	if strings.Contains(raw, "%") {
		a.EncodingObservations = append(a.EncodingObservations, "percent escapes in raw URL")
	}

	// Parse both the original and the decoded value. Hosts with percent
	// escapes can fail the original parse, which is itself a useful warning.
	u, uerr := url.Parse(orig)
	if uerr != nil {
		a.Warnings = append(a.Warnings, "original URL did not parse: "+uerr.Error())
	}
	du, derr := url.Parse(cur)
	if derr != nil {
		du = u
		a.Warnings = append(a.Warnings, "decoded URL did not parse; used original parse for host analysis")
	}
	if du == nil {
		// Nothing parseable: preserve only the defanged raw evidence.
		a.Normalized = defang.URL(raw)
		return a
	}
	rawHost := ""
	if u != nil {
		rawHost = strings.ToLower(u.Hostname())
	} else if m := rawHostRe.FindStringSubmatch(orig); m != nil {
		rawHost = strings.ToLower(m[1])
	}
	a.OriginalHost = defang.Domain(rawHost)
	a.Path = defang.URL(du.EscapedPath())
	a.Query = defang.URL(du.RawQuery)
	a.Fragment = defang.URL(du.Fragment)
	parsedHost := strings.ToLower(du.Hostname())
	if strings.Contains(rawHost, "%") {
		flagSet(&a.Flags, "percent-encoded-host")
	}
	a.ParsedHost = defang.Domain(parsedHost)
	if ascii := domain.ToASCII(parsedHost); ascii != parsedHost {
		a.Transformations = append(a.Transformations, "IDNA ToASCII applied for comparison")
	}

	// ---- Unicode and obfuscation analysis ---------------------------------
	// Mixed-script detection is host-only: an ordinary Latin path under an
	// internationalised host is legitimate, not a homoglyph. Control characters
	// are checked across host and decoded path (EscapedPath would hide them).
	scripts := map[string]bool{}
	for _, r := range parsedHost {
		if r <= unicode.MaxASCII {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
				scripts["Latin"] = true
			}
			continue
		}
		if s := scriptOf(r); s != "" {
			scripts[s] = true
		}
	}
	for _, r := range parsedHost + du.Path {
		if r <= unicode.MaxASCII {
			continue
		}
		if len(a.UnicodeChars) < 20 {
			a.UnicodeChars = append(a.UnicodeChars, string(r))
		}
		if isBidiOrInvisible(r) {
			switch {
			case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
				flagSet(&a.Flags, "bidi-control")
			default:
				flagSet(&a.Flags, "invisible-character")
			}
		}
	}
	for s := range scripts {
		a.Scripts = append(a.Scripts, s)
	}
	sortStrings(a.Scripts)
	if len(scripts) > 1 {
		flagSet(&a.Flags, "mixed-script-host")
	} else if len(a.UnicodeChars) > 0 && net.ParseIP(parsedHost) == nil {
		flagSet(&a.Flags, "unicode-host")
	}
	if punyLabelRe.MatchString(parsedHost) {
		flagSet(&a.Flags, "punycode-host")
	}

	if encodedCtl.MatchString(raw) || encodedCtl.MatchString(cur) {
		flagSet(&a.Flags, "encoded-control-character")
	}
	if traversalRe.MatchString(raw) || traversalRe.MatchString(cur) {
		flagSet(&a.Flags, "path-traversal")
	}
	// A second scheme anywhere in the decoded value means a nested URL.
	if n := strings.Count(strings.ToLower(cur), "http://") + strings.Count(strings.ToLower(cur), "https://"); n > 1 {
		flagSet(&a.Flags, "nested-url")
		a.EncodingObservations = append(a.EncodingObservations, "nested http(s) URL in value")
	}
	for k, vals := range du.Query() {
		if !redirectKeys[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			lv := strings.ToLower(v)
			if strings.Contains(lv, "http://") || strings.Contains(lv, "https://") || strings.Contains(v, "//") {
				flagSet(&a.Flags, "redirect-parameter")
				break
			}
		}
	}

	// ---- safe normal form --------------------------------------------------
	scheme := strings.ToLower(du.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	host := strings.ToLower(parsedHost)
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if ascii := domain.ToASCII(host); ascii != host {
		host = strings.ToLower(ascii)
	}
	port := du.Port()
	if port != "" && !((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) {
		host = net.JoinHostPort(host, port)
	}
	p := du.EscapedPath()
	if p == "" {
		p = "/"
	} else {
		p = path.Clean(p)
	}
	normalized := scheme + "://" + host + p
	if du.RawQuery != "" {
		normalized += "?" + du.RawQuery // query order and parameters are meaningful: never reorder
	}
	if du.Fragment != "" {
		normalized += "#" + du.Fragment
	}
	a.Normalized = defang.URL(normalized)
	return a
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// urlFlagPoints maps an additive obfuscation flag to a modest score. These
// flags are evidence, not verdicts: none alone reaches the Suspicious line.
// BUG-015: punycode-host is deliberately absent here because the detector's
// flag loop already assigns it 8 points; scoring it twice inflated the score.
func urlFlagPoints(flag string) int {
	switch flag {
	case "bidi-control", "mixed-script-host", "double-encoded-url", "nested-url", "percent-encoded-host", "path-traversal", "encoded-control-character":
		return 8
	case "unicode-host", "invisible-character", "redirect-parameter":
		return 4
	}
	return 0
}
