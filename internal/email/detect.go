package email

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"osintmap/internal/brand"
	"osintmap/internal/domain"
	"osintmap/internal/lookalike"
)

// brands maps a brand keyword to the domains that legitimately send for it.
// It is deliberately small and conservative; add your own with the
// protected_domains / protected_brands config options.
var brands = map[string][]string{
	"paypal":    {"paypal.com", "paypal.me"},
	"microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com", "office365.com"},
	"office365": {"microsoft.com", "office.com", "microsoftonline.com", "office365.com"},
	// BUG-017: Google Groups is a legitimate sender for group mail; without
	// these entries its display name/domain were treated as brand impersonation.
	"google":     {"google.com", "gmail.com", "googlemail.com", "youtube.com", "googlegroups.com", "groups.google.com"},
	"apple":      {"apple.com", "icloud.com", "me.com"},
	"amazon":     {"amazon.com", "amazon.in", "amazon.co.uk", "amazonses.com", "amazon.de"},
	"netflix":    {"netflix.com"},
	"dhl":        {"dhl.com", "dhl.de"},
	"fedex":      {"fedex.com"},
	"docusign":   {"docusign.com", "docusign.net"},
	"dropbox":    {"dropbox.com", "dropboxmail.com"},
	"github":     {"github.com", "githubusercontent.com"},
	"slack":      {"slack.com", "slack-edge.com"},
	"okta":       {"okta.com", "oktapreview.com"},
	"linkedin":   {"linkedin.com"},
	"facebook":   {"facebook.com", "facebookmail.com", "meta.com"},
	"instagram":  {"instagram.com", "mail.instagram.com"},
	"adobe":      {"adobe.com", "adobesign.com"},
	"wellsfargo": {"wellsfargo.com"},
	"chase":      {"chase.com"},
	"coinbase":   {"coinbase.com"},
	"binance":    {"binance.com"},
	"sbi":        {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
	"hdfc":       {"hdfcbank.com", "hdfcbank.net"},
	"icici":      {"icicibank.com"},
	"irctc":      {"irctc.co.in"},
}

var freeMail = map[string]bool{
	"gmail.com": true, "yahoo.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true, "aol.com": true,
	"proton.me": true, "protonmail.com": true, "gmx.com": true, "mail.com": true, "icloud.com": true, "yandex.com": true,
	"rediffmail.com": true, "zoho.com": true,
}

var shorteners = map[string]bool{
	"bit.ly": true, "tinyurl.com": true, "t.co": true, "goo.gl": true, "ow.ly": true, "is.gd": true, "buff.ly": true,
	"rebrand.ly": true, "cutt.ly": true, "shorturl.at": true, "tiny.cc": true, "rb.gy": true, "s.id": true, "bl.ink": true,
}

var suspiciousTLDs = map[string]bool{
	"zip": true, "mov": true, "top": true, "xyz": true, "click": true, "country": true, "gq": true, "tk": true, "ml": true,
	"cf": true, "ga": true, "work": true, "support": true, "loan": true, "icu": true, "cyou": true, "rest": true,
}

// benignClusterDomains never link emails into a campaign by themselves: they
// appear in almost every newsletter.
var benignClusterDomains = map[string]bool{
	"google.com": true, "gstatic.com": true, "googleapis.com": true, "microsoft.com": true, "w3.org": true, "apple.com": true,
	"facebook.com": true, "linkedin.com": true, "twitter.com": true, "x.com": true, "youtube.com": true, "outlook.com": true,
	"office.com": true, "amazon.com": true, "github.com": true, "wikipedia.org": true, "example.com": true, "example.org": true,
}

var urgencyWords = map[string][]string{
	"credential": {"verify your account", "confirm your password", "password expires", "password will expire", "update your password",
		"unusual sign-in", "unusual activity", "suspicious activity", "account suspended", "account locked", "account has been limited",
		"re-activate", "reactivate your", "validate your account", "security alert", "login attempt"},
	"urgency": {"within 24 hours", "immediately", "urgent action", "final notice", "last warning", "act now", "expires today", "failure to comply"},
	"payment": {"wire transfer", "invoice attached", "payment overdue", "unpaid invoice", "gift card", "bank details have changed", "change of bank", "remittance"},
}

// Detector holds precomputed look-alike sets for the protected domains.
type Detector struct {
	protected map[string][]string // brand keyword -> legit domains
	once      sync.Once
	lookalike map[string]string // candidate domain -> "technique of original"
	extra     []string          // user's protected domains
	profiles  []brand.Profile   // validated, optional user brand profiles
}

// NewDetector adds the user's own domains/brands to the built-in list.
func NewDetector(protectedDomains, protectedBrands []string) *Detector {
	return NewDetectorWithProfiles(protectedDomains, protectedBrands, nil)
}

// NewDetectorWithProfiles extends NewDetector with validated brand profiles.
// Profiles only add protected domains and keywords: the built-in list is
// preserved, and a profile can be disabled without touching source code.
func NewDetectorWithProfiles(protectedDomains, protectedBrands []string, profiles []brand.Profile) *Detector {
	d := &Detector{protected: map[string][]string{}, extra: protectedDomains, profiles: profiles}
	for k, v := range brands {
		d.protected[k] = append([]string{}, v...)
	}
	for _, dom := range protectedDomains {
		dom = strings.ToLower(strings.TrimSpace(dom))
		if dom == "" {
			continue
		}
		_, sld, _ := domain.SplitSLD(dom)
		d.protected[sld] = append(d.protected[sld], dom)
	}
	for _, b := range protectedBrands {
		b = strings.ToLower(strings.TrimSpace(b))
		if b != "" && len(d.protected[b]) == 0 {
			d.protected[b] = nil // keyword only: any sender claiming it is suspicious unless it contains no known domain
		}
	}
	d.addProfiles()
	return d
}

// addLegit records an authorised domain for a brand/keyword. Authorised
// domains are the whitelist: a domain in this set is never reported as a
// look-alike of, or an impersonation of, that brand.
func (d *Detector) addLegit(key, value string) {
	value = strings.ToLower(strings.Trim(strings.TrimSpace(value), ". "))
	if value == "" || net.ParseIP(value) != nil {
		return
	}
	if _, exists := d.protected[key]; !exists {
		d.protected[key] = nil
	}
	for _, v := range d.protected[key] {
		if v == value {
			return
		}
	}
	d.protected[key] = append(d.protected[key], value)
}

func (d *Detector) addProfiles() {
	for _, p := range d.profiles {
		if !p.IsEnabled() {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(p.ID))
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(p.Name))
		}
		if key == "" {
			continue
		}
		var domains []string
		domains = append(domains, p.OfficialDomains...)
		domains = append(domains, p.RegionalDomains...)
		domains = append(domains, p.Subsidiaries...)
		domains = append(domains, p.EmailDomains...)
		for _, id := range p.SenderIdentities {
			if i := strings.LastIndexByte(id, '@'); i >= 0 {
				domains = append(domains, id[i+1:])
			}
		}
		// Authorised domains are whitelisted for every keyword of this profile
		// as well as for its ID, so an analyst override cannot be re-flagged
		// through a different brand alias.
		domains = append(domains, p.AuthorizedDomains...)
		for _, dom := range domains {
			d.addLegit(key, dom)
		}
		keywords := append(append([]string{}, p.Keywords...), p.ImpersonationPatterns...)
		for _, k := range keywords {
			k = strings.ToLower(strings.TrimSpace(k))
			if len(k) < 3 {
				continue
			}
			if _, exists := d.protected[k]; !exists {
				d.protected[k] = nil
			}
			for _, dom := range domains {
				d.addLegit(k, dom)
			}
			for _, dom := range p.AuthorizedDomains {
				d.addLegit(k, dom)
			}
		}
	}
}

var (
	defaultDet  *Detector
	defaultOnce sync.Once
)

// DefaultDetector is the shared detector for the built-in brand list; its
// look-alike sets are computed once per process.
func DefaultDetector() *Detector {
	defaultOnce.Do(func() { defaultDet = NewDetector(nil, nil) })
	return defaultDet
}

func (d *Detector) build() {
	d.once.Do(func() {
		d.lookalike = map[string]string{}
		generated := 0
		const maxGenerated = 20000 // bound work when many analyst profiles are configured
	outer:
		for _, doms := range d.protected {
			for _, dom := range doms {
				for _, c := range lookalike.Generate(dom, nil, 0) {
					if generated >= maxGenerated {
						break outer
					}
					generated++
					if _, ok := d.lookalike[c.Domain]; !ok {
						d.lookalike[c.Domain] = c.Technique + " of " + dom
					}
				}
			}
		}
		// never flag a protected domain as its own look-alike
		for _, doms := range d.protected {
			for _, dom := range doms {
				delete(d.lookalike, dom)
			}
		}
	})
}

// registrable returns sld.tld for a host ("a.b.example.co.uk" -> "example.co.uk").
func registrable(host string) string {
	host = strings.ToLower(strings.Trim(host, ". "))
	if net.ParseIP(host) != nil {
		return host // an IP has no registrable domain; never cut it into "100.9"
	}
	_, sld, tld := domain.SplitSLD(host)
	if tld == "" {
		return host
	}
	return sld + "." + tld
}

func (d *Detector) isLegit(reg string) bool {
	for _, doms := range d.protected {
		for _, dom := range doms {
			if registrable(dom) == reg {
				return true
			}
		}
	}
	return false
}

// LookalikeOf reports whether host is a look-alike of a protected domain.
func (d *Detector) LookalikeOf(host string) (string, bool) {
	d.build()
	reg := registrable(host)
	if d.isLegit(reg) {
		return "", false
	}
	if v, ok := d.lookalike[reg]; ok {
		return v, true
	}
	// a Unicode host: compare its punycode form
	if a := domain.ToASCII(reg); a != reg {
		if v, ok := d.lookalike[a]; ok {
			return v, true
		}
	}
	// A small, explicit confusable skeleton catches common Cyrillic/Greek
	// substitutions even when the generated look-alike list has no IDN form.
	if skeleton := confusableSkeleton(reg); skeleton != reg {
		for _, doms := range d.protected {
			for _, legit := range doms {
				if confusableSkeleton(registrable(legit)) == skeleton {
					return "Unicode confusable of " + legit, true
				}
			}
		}
	}
	return "", false
}

func confusableSkeleton(s string) string {
	replacer := strings.NewReplacer(
		"а", "a", "ɑ", "a", "с", "c", "ԁ", "d", "е", "e", "ё", "e",
		"һ", "h", "і", "ı", "ı", "i", "ј", "j", "к", "k", "м", "m",
		"ո", "n", "р", "p", "ѕ", "s", "т", "t", "х", "x", "у", "y",
		"о", "o", "գ", "q", "в", "b", "н", "h", "զ", "q",
		"Α", "a", "Β", "b", "Ε", "e", "Ι", "i", "Κ", "k", "Μ", "m",
		"Ν", "n", "Ο", "o", "Ρ", "p", "Τ", "t", "Χ", "x", "Υ", "y",
	)
	return strings.ToLower(replacer.Replace(s))
}

// BrandInDomain returns the brand keyword embedded in the registrable domain's
// name when the domain is not one of the brand's own.
func (d *Detector) BrandInDomain(host string) (string, bool) {
	reg := registrable(host)
	if d.isLegit(reg) {
		return "", false
	}
	_, sld, _ := domain.SplitSLD(reg)
	for b := range d.protected {
		if len(b) >= 4 && strings.Contains(sld, b) {
			return b, true
		}
	}
	return "", false
}

// BrandInName returns a brand named in a display name / anchor text when the
// actual domain is not the brand's.
func (d *Detector) BrandInName(name, senderHost string) (string, bool) {
	n := " " + strings.ToLower(nonWord.ReplaceAllString(name, " ")) + " "
	reg := registrable(senderHost)
	for b, doms := range d.protected {
		if len(b) < 4 {
			continue
		}
		if !strings.Contains(n, " "+b+" ") {
			continue
		}
		legit := false
		for _, dom := range doms {
			if registrable(dom) == reg {
				legit = true
			}
		}
		if !legit {
			return b, true
		}
	}
	return "", false
}

var nonWord = regexp.MustCompile(`[^\p{L}\p{N}]+`)

// ---- URL analysis ------------------------------------------------------------

type linkFacts struct {
	Host  string
	Flags []string
}

// analyseURL returns the host and risk flags of one URL.
func (d *Detector) analyseURL(l rawLink) (linkFacts, bool) {
	raw := l.URL
	if strings.HasPrefix(raw, "//") {
		raw = "http:" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return linkFacts{}, false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ftp":
	default:
		return linkFacts{}, false
	}
	host := strings.ToLower(u.Hostname())
	f := linkFacts{Host: host}
	if ip := net.ParseIP(host); ip != nil {
		f.Flags = append(f.Flags, "ip-address-host")
	} else if _, err := parseDecimalIP(host); err == nil {
		f.Flags = append(f.Flags, "ip-address-host")
	}
	if u.User != nil {
		f.Flags = append(f.Flags, "credentials-in-url")
	}
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		f.Flags = append(f.Flags, "unusual-port")
	}
	reg := registrable(host)
	if shorteners[reg] {
		f.Flags = append(f.Flags, "url-shortener")
	}
	for _, lab := range strings.Split(host, ".") {
		if strings.HasPrefix(lab, "xn--") {
			f.Flags = append(f.Flags, "punycode-host")
			break
		}
	}
	if _, tld := lastLabel(host); suspiciousTLDs[tld] {
		f.Flags = append(f.Flags, "suspicious-tld")
	}
	if net.ParseIP(host) == nil {
		if why, ok := d.LookalikeOf(host); ok {
			f.Flags = append(f.Flags, "lookalike-domain ("+why+")")
		} else if b, ok := d.BrandInDomain(host); ok {
			f.Flags = append(f.Flags, "brand-in-domain ("+b+")")
		}
	}
	// anchor text that shows a different destination than the real one
	if l.Where == "html-href" && l.Text != "" {
		if shown := shownHost(l.Text); shown != "" && registrable(shown) != reg {
			f.Flags = append(f.Flags, "link-text-mismatch")
		}
	}
	if l.Where == "form" {
		f.Flags = append(f.Flags, "form-action")
	}
	return f, true
}

func lastLabel(host string) (string, string) {
	i := strings.LastIndexByte(host, '.')
	if i < 0 {
		return "", host
	}
	return host[:i], host[i+1:]
}

func parseDecimalIP(h string) (net.IP, error) {
	var n uint64
	if h == "" || len(h) > 10 {
		return nil, net.InvalidAddrError("not decimal")
	}
	for _, c := range h {
		if c < '0' || c > '9' {
			return nil, net.InvalidAddrError("not decimal")
		}
		n = n*10 + uint64(c-'0')
	}
	if n > 0xffffffff {
		return nil, net.InvalidAddrError("too big")
	}
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)), nil
}

var shownRe = regexp.MustCompile(`(?i)(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#\s]|$)`)

// shownHost extracts a host the anchor text *claims* to point to.
func shownHost(text string) string {
	m := shownRe.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return ""
	}
	return strings.ToLower(m[1])
}

// ---- attachments -----------------------------------------------------------------

var execExt = setOf("exe", "scr", "com", "pif", "bat", "cmd", "msi", "dll", "jar", "cpl", "hta", "lnk", "vbs", "vbe", "js", "jse",
	"wsf", "wsh", "ps1", "reg", "apk", "iso", "img", "vhd", "vhdx", "chm", "msc", "sh", "appx", "msix")
var macroExt = setOf("docm", "xlsm", "pptm", "dotm", "xlam", "xlsb", "ppam", "sldm")
var archiveExt = setOf("zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj", "z", "bz2", "xz")
var htmlExt = setOf("html", "htm", "xhtml", "shtml", "svg", "mht", "mhtml")
var docExt = setOf("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "rtf")

func setOf(s ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range s {
		m[x] = true
	}
	return m
}

// attachmentFlags inspects only the file name and the first bytes.
func attachmentFlags(a rawAtt) []string {
	name := strings.ToLower(a.Name)
	var flags []string
	if strings.ContainsAny(name, "\u202e\u202d\u202a\u202b") {
		flags = append(flags, "right-to-left-override-in-name")
	}
	ext := ""
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		ext = name[i+1:]
	}
	switch {
	case execExt[ext]:
		flags = append(flags, "executable-type")
	case macroExt[ext]:
		flags = append(flags, "macro-enabled-document")
	case htmlExt[ext]:
		flags = append(flags, "html-or-script-attachment")
	case archiveExt[ext]:
		flags = append(flags, "archive")
	}
	if parts := strings.Split(name, "."); len(parts) >= 3 {
		pre := parts[len(parts)-2]
		if docExt[pre] && (execExt[ext] || htmlExt[ext] || macroExt[ext]) {
			flags = append(flags, "double-extension")
		}
	}
	h := a.Head
	switch {
	case len(h) >= 2 && h[0] == 'M' && h[1] == 'Z' && !execExt[ext]:
		flags = append(flags, "content-is-windows-executable")
	case len(h) >= 4 && h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F' && !execExt[ext]:
		flags = append(flags, "content-is-elf-executable")
	case len(h) >= 4 && string(h[:4]) == "PK\x03\x04" && (ext == "pdf" || ext == "jpg" || ext == "png" || ext == "txt"):
		flags = append(flags, "content-is-zip-not-"+ext)
	case len(h) >= 5 && string(h[:5]) == "%PDF-" && ext != "pdf" && ext != "":
		flags = append(flags, "content-is-pdf-not-"+ext)
	}
	lh := strings.ToLower(string(h))
	if !htmlExt[ext] && (strings.Contains(lh, "<script") || strings.Contains(lh, "<html")) && ext != "txt" && ext != "eml" {
		flags = append(flags, "content-is-html-script")
	}
	// Compare the declared MIME type with the observed magic bytes. This is
	// independent of the file name and catches "PDF" labels on ZIP/PE data.
	if observed := magicKind(h); observed != "" {
		declared := mimeKind(a.CType)
		if declared != "" && declared != "octet-stream" && declared != observed {
			flags = append(flags, "declared-content-type-mismatch("+declared+"-vs-"+observed+")")
		}
	}
	return flags
}

// magicKind returns the content kind indicated by the first decoded bytes.
func magicKind(h []byte) string {
	switch {
	case len(h) >= 2 && h[0] == 'M' && h[1] == 'Z':
		return "executable"
	case len(h) >= 4 && h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F':
		return "executable"
	case len(h) >= 4 && string(h[:4]) == "PK\x03\x04":
		return "archive"
	case len(h) >= 5 && string(h[:5]) == "%PDF-":
		return "pdf"
	}
	if strings.Contains(strings.ToLower(string(h)), "<html") || strings.Contains(strings.ToLower(string(h)), "<script") {
		return "html"
	}
	return ""
}

func mimeKind(ct string) string {
	ct = strings.ToLower(ct)
	switch {
	case strings.Contains(ct, "pdf"):
		return "pdf"
	case strings.Contains(ct, "msword"), strings.Contains(ct, "officedocument"), strings.Contains(ct, "ms-excel"), strings.Contains(ct, "ms-powerpoint"):
		return "document"
	case strings.Contains(ct, "image/"):
		return "image"
	case strings.Contains(ct, "zip"), strings.Contains(ct, "tar"), strings.Contains(ct, "compressed"), strings.Contains(ct, "rar"):
		return "archive"
	case strings.Contains(ct, "text/html"):
		return "html"
	case strings.Contains(ct, "javascript"), strings.Contains(ct, "x-msdownload"), strings.Contains(ct, "executable"):
		return "executable"
	case strings.Contains(ct, "text/plain"), strings.HasPrefix(ct, "text/"):
		return "text"
	case strings.Contains(ct, "octet-stream"):
		return "octet-stream"
	}
	return ""
}

// keywordCategories returns which urgency/credential categories appear in text.
func keywordCategories(text string) []string {
	t := strings.ToLower(text)
	var out []string
	for _, cat := range []string{"credential", "urgency", "payment"} {
		for _, w := range urgencyWords[cat] {
			if strings.Contains(t, w) {
				out = append(out, cat)
				break
			}
		}
	}
	return out
}

// urlHost returns the host of an http(s)/ftp URL without any analysis.
func (d *Detector) urlHost(l rawLink) (string, bool) {
	raw := l.URL
	if strings.HasPrefix(raw, "//") {
		raw = "http:" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ftp":
		return strings.ToLower(u.Hostname()), true
	}
	return "", false
}
