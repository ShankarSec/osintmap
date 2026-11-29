// Package lookalike generates typosquat / homoglyph variants of a domain and
// checks which are registered, who they mail-enable and whether they hold
// fresh certificates (the classic phishing set-up).
package lookalike

import (
	"sort"
	"strings"

	"osintmap/internal/domain"
)

type Candidate struct {
	Domain    string // ASCII / punycode form
	Unicode   string // display form when different
	Technique string
}

// Techniques lists every generator in the order used for round-robin pruning.
var Techniques = []string{
	"homoglyph", "transposition", "omission", "replacement", "repetition", "hyphenation",
	"tld-swap", "combosquat", "vowel-swap", "insertion", "addition", "bitsquat", "subdomain",
}

var qwerty = map[rune]string{
	'1': "2q", '2': "3wq1", '3': "4ew2", '4': "5re3", '5': "6tr4", '6': "7yt5", '7': "8uy6", '8': "9iu7", '9': "0oi8", '0': "po9",
	'q': "12wa", 'w': "3esaq2", 'e': "4rdsw3", 'r': "5tfde4", 't': "6ygfr5", 'y': "7uhgt6", 'u': "8ijhy7", 'i': "9okju8", 'o': "0plki9", 'p': "lo0",
	'a': "qwsz", 's': "edxzaw", 'd': "rfcxse", 'f': "tgvcdr", 'g': "yhbvft", 'h': "ujnbgy", 'j': "ikmnhu", 'k': "olmji", 'l': "kop",
	'z': "asx", 'x': "zsdc", 'c': "xdfv", 'v': "cfgb", 'b': "vghn", 'n': "bhjm", 'm': "njk",
}

// ASCII look-alikes (single or multi-character swaps).
var asciiGlyphs = [][2]string{
	{"o", "0"}, {"0", "o"}, {"l", "1"}, {"1", "l"}, {"i", "l"}, {"l", "i"}, {"i", "1"},
	{"m", "rn"}, {"rn", "m"}, {"w", "vv"}, {"vv", "w"}, {"d", "cl"}, {"cl", "d"},
	{"s", "5"}, {"5", "s"}, {"g", "q"}, {"q", "g"}, {"b", "d"}, {"n", "m"}, {"u", "v"}, {"v", "u"},
	{"h", "ln"}, {"e", "3"}, {"a", "4"}, {"t", "7"}, {"z", "2"},
}

// Unicode confusables (Cyrillic, Greek, Armenian, Latin extended).
var unicodeGlyphs = map[rune][]rune{
	'a': {'а'}, 'e': {'е'}, 'o': {'о', 'ο'}, 'p': {'р'}, 'c': {'с'}, 'x': {'х'}, 'y': {'у'},
	'i': {'і'}, 's': {'ѕ'}, 'j': {'ј'}, 'd': {'ԁ'}, 'h': {'һ'}, 'n': {'ո'}, 'u': {'υ'},
	'v': {'ν'}, 'k': {'κ'}, 'w': {'ԝ'}, 'g': {'ɡ'}, 'l': {'ӏ'}, 'q': {'ԛ'},
}

var commonTLDs = []string{
	"com", "net", "org", "co", "io", "info", "biz", "xyz", "online", "site", "app", "dev",
	"tech", "top", "club", "store", "shop", "cc", "us", "in", "co.in", "uk", "co.uk",
	"eu", "ru", "cn", "ai", "me", "tv", "pro", "live", "cloud", "support", "services",
}

var keywords = []string{
	"login", "secure", "support", "account", "verify", "update", "billing", "portal", "mail",
	"online", "official", "helpdesk", "service", "app", "web", "pay", "signin", "auth", "sso", "vpn", "admin",
}

func isVowel(r rune) bool { return strings.ContainsRune("aeiou", r) }

type gen map[string][]string // technique -> mutated SLD strings

func (g gen) add(tech, s string) { g[tech] = append(g[tech], s) }

func mutate(sld string) gen {
	g := gen{}
	rs := []rune(sld)
	n := len(rs)

	for i := 0; i < n; i++ {
		// omission
		if n > 1 {
			g.add("omission", string(rs[:i])+string(rs[i+1:]))
		}
		// repetition
		g.add("repetition", string(rs[:i+1])+string(rs[i:]))
		// keyboard replacement / insertion
		for _, k := range qwerty[rs[i]] {
			g.add("replacement", string(rs[:i])+string(k)+string(rs[i+1:]))
			g.add("insertion", string(rs[:i])+string(k)+string(rs[i:]))
			g.add("insertion", string(rs[:i+1])+string(k)+string(rs[i+1:]))
		}
		// vowel swap
		if isVowel(rs[i]) {
			for _, v := range "aeiou" {
				if v != rs[i] {
					g.add("vowel-swap", string(rs[:i])+string(v)+string(rs[i+1:]))
				}
			}
		}
		// bit flips
		for bit := 0; bit < 8; bit++ {
			if rs[i] < 128 {
				b := byte(rs[i]) ^ (1 << bit)
				if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
					g.add("bitsquat", string(rs[:i])+string(rune(b))+string(rs[i+1:]))
				}
			}
		}
		// unicode homoglyphs
		for _, u := range unicodeGlyphs[rs[i]] {
			g.add("homoglyph", string(rs[:i])+string(u)+string(rs[i+1:]))
		}
	}
	// transposition
	for i := 0; i+1 < n; i++ {
		if rs[i] != rs[i+1] {
			t := append([]rune{}, rs...)
			t[i], t[i+1] = t[i+1], t[i]
			g.add("transposition", string(t))
		}
	}
	// hyphenation + subdomain split
	for i := 1; i < n; i++ {
		g.add("hyphenation", string(rs[:i])+"-"+string(rs[i:]))
		g.add("subdomain", string(rs[:i])+"."+string(rs[i:]))
	}
	// addition
	for _, c := range "abcdefghijklmnopqrstuvwxyz0123456789" {
		g.add("addition", sld+string(c))
	}
	// ascii homoglyph pairs
	for _, p := range asciiGlyphs {
		for idx := 0; idx+len(p[0]) <= len(sld); idx++ {
			if sld[idx:idx+len(p[0])] == p[0] {
				g.add("homoglyph", sld[:idx]+p[1]+sld[idx+len(p[0]):])
			}
		}
	}
	// combosquat
	for _, k := range keywords {
		g.add("combosquat", sld+"-"+k)
		g.add("combosquat", k+"-"+sld)
		g.add("combosquat", sld+k)
	}
	return g
}

func validDomain(d string) (ascii string, ok bool) {
	ascii = domain.ToASCII(d)
	if len(ascii) > 253 || strings.HasPrefix(ascii, ".") || strings.HasSuffix(ascii, ".") {
		return "", false
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			if !domain.ValidLabel(strings.TrimPrefix(l, "xn--"), true) && !strings.Contains(l, "-") {
				return "", false
			}
			if len(l) > 63 || strings.HasSuffix(l, "-") {
				return "", false
			}
			continue
		}
		if !domain.ValidLabel(l, true) {
			return "", false
		}
	}
	return ascii, true
}

// Generate returns up to max candidates (0 = unlimited) for the registrable
// part of d, taking techniques round-robin so each is represented.
func Generate(d string, techniques []string, max int) []Candidate {
	_, sld, tld := domain.SplitSLD(d)
	original := sld + "." + tld
	want := map[string]bool{}
	if len(techniques) == 0 {
		for _, t := range Techniques {
			want[t] = true
		}
	}
	for _, t := range techniques {
		want[strings.ToLower(strings.TrimSpace(t))] = true
	}

	g := mutate(strings.ToLower(sld))
	for _, t := range commonTLDs {
		if t != tld {
			g.add("tld-swap", sld+"."+t) // marker: full domain, handled below
		}
	}

	seen := map[string]bool{original: true}
	lists := map[string][]Candidate{}
	for _, tech := range Techniques {
		if !want[tech] {
			continue
		}
		raw := g[tech]
		sort.Strings(raw)
		for _, m := range raw {
			full := m + "." + tld
			if tech == "tld-swap" {
				full = m
			}
			ascii, ok := validDomain(full)
			if !ok || seen[ascii] {
				continue
			}
			seen[ascii] = true
			c := Candidate{Domain: ascii, Technique: tech}
			if u := domain.ToUnicode(ascii); u != ascii {
				c.Unicode = u
			}
			lists[tech] = append(lists[tech], c)
		}
	}

	var out []Candidate
	for round := 0; ; round++ {
		added := false
		for _, tech := range Techniques {
			if round < len(lists[tech]) {
				out = append(out, lists[tech][round])
				added = true
				if max > 0 && len(out) >= max {
					return out
				}
			}
		}
		if !added {
			break
		}
	}
	return out
}
