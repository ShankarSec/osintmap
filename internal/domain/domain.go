// Package domain normalises user input and offers small DNS-name helpers.
package domain

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	labelRe       = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	strictLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidLabel reports whether l is a valid ASCII DNS label. strict forbids
// underscores (used for registrable lookalike names).
func ValidLabel(l string, strict bool) bool {
	if strict {
		return strictLabelRe.MatchString(l)
	}
	return labelRe.MatchString(l)
}

// ToASCII converts each non-ASCII label to its xn-- punycode form.
func ToASCII(s string) string {
	labels := strings.Split(s, ".")
	for i, l := range labels {
		if isASCII(l) {
			continue
		}
		labels[i] = "xn--" + punyEncode(strings.ToLower(l))
	}
	return strings.Join(labels, ".")
}

// ToUnicode converts xn-- labels back for display; undecodable labels are kept.
func ToUnicode(s string) string {
	labels := strings.Split(s, ".")
	for i, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			if u, err := punyDecode(l[4:]); err == nil {
				labels[i] = u
			}
		}
	}
	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 128 {
			return false
		}
	}
	return true
}

// Normalize accepts "Example.COM", "https://example.com/path", "example.com:443"
// and returns the lowercase ASCII (punycode) domain.
func Normalize(in string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(in))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "http://"), "https://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, ".")
	if s == "" {
		return "", errors.New("empty domain")
	}
	if net.ParseIP(s) != nil {
		return "", errors.New("IP addresses are not supported, please give a domain name")
	}
	if strings.ContainsAny(s, " *") {
		return "", fmt.Errorf("invalid domain %q", in)
	}
	a := ToASCII(s)
	labels := strings.Split(a, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%q is not a fully qualified domain (example: example.com)", in)
	}
	for _, l := range labels {
		if !ValidLabel(l, false) {
			return "", fmt.Errorf("invalid label %q in %q", l, in)
		}
	}
	if len(a) > 253 {
		return "", errors.New("domain too long")
	}
	return a, nil
}

// Common multi-part public suffixes. Not a full public-suffix list, but it
// covers the cases people hit most; unknown suffixes fall back to one label.
var multiSuffix = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "me.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true,
	"co.nz": true, "org.nz": true, "co.za": true, "co.in": true, "net.in": true,
	"org.in": true, "gov.in": true, "ac.in": true, "co.jp": true, "ne.jp": true,
	"or.jp": true, "com.br": true, "net.br": true, "com.cn": true, "net.cn": true,
	"org.cn": true, "com.mx": true, "com.tr": true, "com.sg": true, "com.hk": true,
	"com.tw": true, "co.kr": true, "com.ar": true, "com.co": true, "com.my": true,
	"com.ph": true, "com.pk": true, "com.sa": true, "com.eg": true, "co.id": true,
	"com.ua": true, "co.il": true, "com.vn": true, "com.ng": true, "co.ke": true,
}

// SplitSLD splits a domain into (prefix, sld, tld): "a.b.example.co.uk" ->
// ("a.b", "example", "co.uk").
func SplitSLD(d string) (prefix, sld, tld string) {
	labels := strings.Split(d, ".")
	n := len(labels)
	if n < 2 {
		return "", d, ""
	}
	tldN := 1
	if n >= 3 && multiSuffix[strings.Join(labels[n-2:], ".")] {
		tldN = 2
	}
	tld = strings.Join(labels[n-tldN:], ".")
	sld = labels[n-tldN-1]
	prefix = strings.Join(labels[:n-tldN-1], ".")
	return
}

var winReserved = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// SafeDirName turns a domain into a folder name that is valid on Windows and
// Linux (Windows treats names such as "con.com" or "nul.example" as devices).
func SafeDirName(d string) string {
	s := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return '_'
	}, d)
	first := s
	if i := strings.IndexByte(s, '.'); i >= 0 {
		first = s[:i]
	}
	if winReserved[first] {
		s = "_" + s
	}
	s = strings.Trim(s, ". ")
	if s == "" {
		return "_"
	}
	return s
}
