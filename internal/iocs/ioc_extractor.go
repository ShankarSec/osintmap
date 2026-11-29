package iocs

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"regexp"
	"strings"

	"osintmap/internal/defang"
)

// MaxInputBytes and MaxIndicators bound work on hostile documents.
const (
	MaxInputBytes  = 8 << 20
	MaxIndicators  = 5000
	MinTokenLength = 3
)

type pattern struct {
	typ Type
	re  *regexp.Regexp
	grp int // capture group to use (0 = whole match)
}

// patterns is ordered: longer, more specific token shapes come first so a
// SHA-256 is not also reported as truncated pieces of another hash type.
var patterns = []pattern{
	{TypeURL, regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s<>"'()\[\]{}\\^|` + "`" + `]+`), 0},
	{TypeEmail, regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), 0},
	{TypeEthereum, regexp.MustCompile(`\b0x[a-fA-F0-9]{40}\b`), 0},
	{TypeBitcoin, regexp.MustCompile(`\b(?:bc1[a-zA-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b`), 0},
	{TypeMonero, regexp.MustCompile(`\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b`), 0},
	{TypeSHA512, regexp.MustCompile(`\b[a-fA-F0-9]{128}\b`), 0},
	{TypeSHA256, regexp.MustCompile(`\b[a-fA-F0-9]{64}\b`), 0},
	{TypeSHA1, regexp.MustCompile(`\b[a-fA-F0-9]{40}\b`), 0},
	{TypeMD5, regexp.MustCompile(`\b[a-fA-F0-9]{32}\b`), 0},
	{TypeIPv4, regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), 0},
	{TypeIPv6, regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b`), 0},
	{TypeRegistryKey, regexp.MustCompile(`(?i)\b(?:HKEY_[A-Z_]+|HK(?:CU|LM|CR|U))\\[^\s\\]+(?:\\[^\s\\]+)*`), 0},
	{TypeWindowsPath, regexp.MustCompile(`(?i)\b[A-Z]:\\(?:[^\s\\]+\\)*[^\s\\]+`), 0},
	{TypeLinuxPath, regexp.MustCompile(`(?:/[A-Za-z0-9_.+-]+){2,8}`), 0},
	{TypeFilename, regexp.MustCompile(`(?i)\b[A-Za-z0-9_.-]+\.(?:exe|dll|doc|docx|xls|xlsx|pdf|js|vbs|ps1|bat|cmd|scr|zip|rar|7z|jar|lnk|docm|xlsm)\b`), 0},
	{TypeMutex, regexp.MustCompile(`(?i)\b(?:global\\|local\\)?mutex[\\-_][A-Za-z0-9_.-]{4,64}\b`), 0},
	{TypeTelegram, regexp.MustCompile(`(?i)(?:@|t\.me/)[A-Za-z0-9_]{5,32}\b`), 0},
	{TypeSocial, regexp.MustCompile(`(?i)\b(?:github|twitter|x)\.com/[A-Za-z0-9_]{1,30}\b`), 0},
	{TypeDiscord, regexp.MustCompile(`\b\d{17,20}\b`), 0},
	{TypePhone, regexp.MustCompile(`(?:\+?\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b`), 0},
	{TypeUsername, regexp.MustCompile(`(?i)\b(?:user|username|login|account)[:=]\s*([A-Za-z0-9_.-]{3,32})\b`), 1},
	{TypeHostname, regexp.MustCompile(`\b[A-Za-z0-9][A-Za-z0-9-]{1,61}\.(?:local|internal|lan|corp|localdomain)\b`), 0},
	{TypeDomain, regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b`), 0},
}

// Extractor extracts all supported indicator types from untrusted text. Raw
// values are hashed and never retained; display values are defanged.
type Extractor struct{}

func NewExtractor() *Extractor { return &Extractor{} }

// Extract returns deduplicated indicators in first-seen order, bounded by
// MaxIndicators. Defanged input is refanged only for canonical hashing; the
// display form is always defanged again.
func (e *Extractor) Extract(text, source string) []Indicator {
	if len(text) > MaxInputBytes {
		text = text[:MaxInputBytes]
	}
	refanged := defang.Refang(text)
	wasDefanged := refanged != text
	seen := map[string]bool{}
	var out []Indicator
	for _, p := range patterns {
		for _, m := range p.re.FindAllStringSubmatch(refanged, -1) {
			if len(out) >= MaxIndicators {
				return out
			}
			raw := m[0]
			if p.grp > 0 && p.grp < len(m) {
				raw = m[p.grp]
			}
			raw = strings.TrimRight(raw, ".,;:!?'\"")
			if p.typ == TypeIPv4 && !validIPv4(raw) {
				continue
			}
			if p.typ == TypeIPv6 && net.ParseIP(raw) == nil {
				continue
			}
			key := string(p.typ) + "|" + strings.ToLower(raw)
			if seen[key] {
				continue
			}
			seen[key] = true
			val := Display(p.typ, raw)
			ind := Indicator{
				Type: p.typ, Value: val, Source: source,
				RawHash: shaHex(key), RawSHA256: shaHex(raw), Validation: Valid,
			}
			if wasDefanged {
				ind.Validation = DefangedValue
				ind.Reason = "indicator was defanged in the source; refanged for matching only"
			}
			out = append(out, ind)
		}
	}
	return out
}

// Display defangs an indicator for safe rendering.
func Display(t Type, raw string) string {
	switch t {
	case TypeURL, TypeSocial, TypeUsername, TypeTelegram:
		return defang.URL(raw)
	default:
		return defang.Text(raw)
	}
}

func validIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

func shaHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// URLHost returns the host of a URL indicator, refanged for parsing.
func URLHost(value string) string {
	u, err := url.Parse(defang.Refang(value))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
