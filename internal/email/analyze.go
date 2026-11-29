package email

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"osintmap/internal/auth"
	"osintmap/internal/defang"
	"osintmap/internal/scoring"
)

// Options configure the analyser.
type Options struct {
	MaxAttachmentBytes int64         // per-attachment hashing cap (default 25 MB)
	DKIMLookup         KeyLookup     // nil disables DKIM key lookups (result: "none")
	AuthResolver       auth.Resolver // nil disables independent SPF/DMARC evaluation (legacy behaviour)
	Detector           *Detector
	Now                func() time.Time
}

func (o *Options) defaults() {
	if o.MaxAttachmentBytes <= 0 {
		o.MaxAttachmentBytes = 25 << 20
	}
	if o.Detector == nil {
		o.Detector = DefaultDetector()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

// MaxMessageBytes is the largest .eml accepted: attachments are base64
// (4/3 overhead) and a message may carry a couple of them.
func (o Options) MaxMessageBytes() int64 {
	o2 := o
	o2.defaults()
	return o2.MaxAttachmentBytes*2 + 8<<20
}

// Category caps for the e-mail score (a score is the sum of capped categories).
var caps = map[string]int{"Authentication": 40, "Spoofing": 50, "Links": 35, "Attachments": 40, "Content": 15}

var catOrder = []string{"Authentication", "Spoofing", "Links", "Attachments", "Content"}

type scorer struct {
	engine *scoring.Engine
	raw    []Reason // all fired rules, before caps, for structured findings
}

// emailEngine is the shared-scoring adapter for the e-mail engine. Its caps,
// ordering and bound are exactly the values used by the original scorer.
func emailEngine() *scoring.Engine {
	return scoring.NewEngine(scoring.EngineConfig{
		Name:     "email-risk",
		Order:    catOrder,
		Caps:     caps,
		MaxScore: 100,
		Sort:     scoring.SortPoints,
	})
}

func newScorer() *scorer { return &scorer{engine: emailEngine()} }

func (s *scorer) add(cat string, pts int, text string) {
	r := Reason{Category: cat, Points: pts, Text: text}
	s.raw = append(s.raw, r)
	s.engine.Add(scoring.RiskFactor{
		Code:        emailRuleCode(cat, text),
		Category:    cat,
		RawPoints:   pts,
		Points:      pts,
		Severity:    scoring.ParseSeverity(severityFor(pts)),
		Confidence:  scoring.ConfidenceUnknown,
		Text:        text,
		Explanation: text,
	})
}

func emailRuleCode(cat, text string) string {
	upper := strings.ToUpper(cat)
	for _, token := range []string{"SPF", "DKIM", "DMARC", "Reply-To", "Return-Path", "look-alike", "macro", "archive", "form", "Message-ID"} {
		if strings.Contains(text, token) {
			return upper + "-" + strings.ToUpper(strings.ReplaceAll(token, "-", ""))
		}
	}
	return upper + "-RULE"
}

// total applies per-category caps and returns the score and ordered reasons.
// It is now a view of the shared assessment, with byte-identical reason text.
func (s *scorer) total() (int, []Reason) {
	a := s.engine.Assessment()
	for i := range a.Factors {
		f := &a.Factors[i]
		if f.IsCap() {
			continue
		}
		f.Display = fmt.Sprintf("+%d %s: %s", f.Points, f.Category, f.Text)
	}
	all := make([]Reason, 0, len(a.Factors))
	for _, f := range a.Factors {
		if f.IsCap() {
			all = append(all, Reason{Category: f.Category, Text: f.Explanation})
			continue
		}
		all = append(all, Reason{Category: f.Category, Points: f.Points, Text: fmt.Sprintf("+%d %s: %s", f.Points, f.Category, f.Text)})
	}
	return a.Score, all
}

// Verdict names a score.
func Verdict(score int) string {
	switch {
	case score >= PhishingFrom:
		return VerdictPhishing
	case score >= SuspiciousFrom:
		return VerdictSuspicious
	}
	return VerdictClean
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var replyPrefix = regexp.MustCompile(`^\s*((re|fw|fwd|aw|wg|sv)\s*:\s*)+`)
var digits = regexp.MustCompile(`\d+`)

// NormalizeSubject lower-cases, strips reply/forward prefixes, collapses digit
// runs and whitespace. Campaigns reuse a template with changing numbers/names.
func NormalizeSubject(s string) string {
	s = strings.ToLower(replyPrefix.ReplaceAllString(strings.ToLower(s), ""))
	s = digits.ReplaceAllString(s, "#")
	return strings.Join(strings.Fields(s), " ")
}

func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:] // never keep a path component
	}
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) // rune-safe: never split a multibyte character
	}
	return s
}

func trim(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return ""
}

// AnalyzeFile reads one .eml from disk (the whole file is read once; the
// batch runner bounds how many files are in memory at the same time).
func AnalyzeFile(ctx context.Context, path string, o Options) *Result {
	o.defaults()
	res := &Result{File: filepath.Base(path), AnalyzedAt: o.Now().UTC()}
	fi, err := os.Stat(path)
	if err != nil {
		res.Error = err.Error()
		return finalizeError(res)
	}
	if !fi.Mode().IsRegular() {
		res.Error = "not a regular file"
		return finalizeError(res)
	}
	res.Size = fi.Size()
	if fi.Size() > o.MaxMessageBytes() {
		res.Error = fmt.Sprintf("message is %d MB, above the %d MB limit derived from the attachment cap; not analysed", fi.Size()>>20, o.MaxMessageBytes()>>20)
		return finalizeError(res)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		res.Error = err.Error()
		return finalizeError(res)
	}
	return AnalyzeBytes(ctx, raw, res.File, o)
}

func finalizeError(r *Result) *Result {
	r.ID = sha(r.File + r.Error)[:12]
	r.Verdict, r.Subject = "Error", ""
	return r
}

// AnalyzeBytes analyses an in-memory message.
func AnalyzeBytes(ctx context.Context, raw []byte, name string, o Options) *Result {
	o.defaults()
	sum := sha(string(raw))
	res := &Result{ID: sum[:12], File: filepath.Base(name), SHA256: sum, Size: int64(len(raw)), AnalyzedAt: o.Now().UTC()}
	p, err := parseMessage(raw, o.MaxAttachmentBytes)
	if err != nil {
		res.Error = err.Error()
		res.Verdict = "Error"
		return res
	}
	det := o.Detector
	sc := newScorer()

	res.Subject = trim(defang.Text(p.Subject), 200)
	fromDom := domainOf(p.FromAddr)
	res.From = defang.Domain(p.FromAddr)
	res.FromName = trim(defang.Text(p.FromName), 120)
	if p.ReturnPath != "" {
		res.ReturnPath = defang.Domain(p.ReturnPath)
	}
	if p.ReplyToAddr != "" {
		res.ReplyTo = defang.Domain(p.ReplyToAddr)
	}
	if p.SendingIP != "" {
		res.SendingIP = defang.Domain(p.SendingIP)
	}
	if d := p.Header.Get("Date"); d != "" {
		if t, err := mail.ParseDate(d); err == nil {
			res.Date = t.UTC().Format(time.RFC3339)
		}
	}
	for _, n := range p.Notes {
		sc.add("Content", 3, n)
	}

	// ---- authentication ------------------------------------------------------
	res.Auth = ParseAuthResults(p.Header["Authentication-Results"], p.Header["Received-Spf"])
	if o.DKIMLookup != nil {
		res.Auth.DKIMChecked = VerifyDKIM(ctx, p, fromDom, o.DKIMLookup, o.Now())
	}
	switch res.Auth.SPF {
	case "fail":
		sc.add("Authentication", 15, "SPF failed: the sending server is not authorised for the envelope domain")
	case "softfail":
		sc.add("Authentication", 8, "SPF soft-failed")
	case "temperror", "permerror":
		sc.add("Authentication", 4, "SPF could not be evaluated ("+res.Auth.SPF+")")
	}
	dkimFail, dkimPass, dkimAlignedPass := false, false, false
	for _, d := range res.Auth.DKIMChecked {
		switch d.Result {
		case "fail":
			dkimFail = true
			// BUG-011: a verified body/header modification is materially
			// different from a weak key or revoked selector. The flat 12-point
			// penalty left both tampered fixtures below SuspiciousFrom (30).
			points := 12
			if dkimTampering(d.Reason) {
				points = 30
			}
			sc.add("Authentication", points, fmt.Sprintf("DKIM signature by %s did not verify: %s", d.Domain, d.Reason))
		case "permerror", "temperror":
			sc.add("Authentication", 4, fmt.Sprintf("DKIM could not be verified (%s): %s", d.Result, d.Reason))
		case "pass":
			dkimPass = true
			if d.AlignedWithFrom {
				dkimAlignedPass = true
			}
		}
	}
	if !dkimFail && res.Auth.DKIM == "fail" {
		sc.add("Authentication", 12, "DKIM failed according to the receiving server")
	}
	if res.Auth.DMARC == "fail" {
		sc.add("Authentication", 20, "DMARC failed: From domain is not authenticated by SPF or DKIM")
	}
	if dkimPass && !dkimAlignedPass && fromDom != "" {
		sc.add("Authentication", 6, "valid DKIM signature does not align with the From domain")
	}
	if res.Auth.SPF == "unknown" && res.Auth.DKIM == "unknown" && res.Auth.DMARC == "unknown" && len(res.Auth.DKIMChecked) == 0 {
		sc.add("Authentication", 5, "no authentication results or DKIM signature present")
	}

	// ---- independent SPF / DMARC (opt-in, additive) -----------------------------
	// The legacy score and findings above are deliberately left untouched: old
	// reports and snapshots stay byte-identical. When a resolver is supplied we
	// additionally evaluate SPF and DMARC ourselves and emit their factors
	// through the shared scoring framework. DKIM is only interpreted here; it is
	// never re-implemented.
	if o.AuthResolver != nil {
		envDomain := domainOf(p.ReturnPath)
		if envDomain == "" {
			envDomain = fromDom
		}
		spf := auth.EvaluateSPF(ctx, auth.SPFInput{
			IP: net.ParseIP(p.SendingIP), Domain: envDomain, HELO: envDomain,
		}, o.AuthResolver)
		dkimObs := make([]auth.DKIMObservation, 0, len(res.Auth.DKIMChecked))
		for _, d := range res.Auth.DKIMChecked {
			dkimObs = append(dkimObs, auth.DKIMObservation{
				Domain: d.Domain, Selector: d.Selector, Algorithm: d.Algorithm,
				Result: d.Result, Reason: d.Reason, AlignedWithFrom: d.AlignedWithFrom,
			})
		}
		// BUG-009: EvaluateSPF and VerifyDKIM return defanged domains for safe
		// display, but DMARC alignment must compare canonical domains. Refang
		// copies for the evaluation only; the stored observations stay defanged.
		alignSPF := spf
		alignSPF.Domain = defang.Refang(spf.Domain)
		alignDKIM := make([]auth.DKIMObservation, 0, len(dkimObs))
		for _, d := range dkimObs {
			x := d
			x.Domain = defang.Refang(d.Domain)
			alignDKIM = append(alignDKIM, x)
		}
		dm := auth.EvaluateDMARC(ctx, auth.DMARCInput{
			FromDomain: fromDom, SPF: alignSPF, DKIM: alignDKIM,
		}, o.AuthResolver)
		assessment := auth.Assess(scoring.Subject{
			Kind: "email-auth", ID: res.ID, Name: res.Subject,
		}, spf, dm, dkimObs)
		res.AuthIndependent = &auth.AuthAssessment{
			SPF: spf, DMARC: dm, DKIM: dkimObs,
			Timeline:   auth.AssessmentTimeline(p.FromAddr, spf, dkimObs, dm, assessment),
			Assessment: assessment,
		}
	}

	// ---- spoofing --------------------------------------------------------------
	if fromDom == "" {
		sc.add("Spoofing", 10, "no valid From address")
	}
	if p.ReturnPath != "" && fromDom != "" && registrable(domainOf(p.ReturnPath)) != registrable(fromDom) {
		sc.add("Spoofing", 8, "Return-Path domain differs from the From domain ("+defang.Domain(domainOf(p.ReturnPath))+" vs "+defang.Domain(fromDom)+")")
	}
	if p.ReplyToAddr != "" && fromDom != "" && registrable(domainOf(p.ReplyToAddr)) != registrable(fromDom) {
		pts := 12
		if freeMail[registrable(domainOf(p.ReplyToAddr))] {
			pts = 16
		}
		sc.add("Spoofing", pts, "Reply-To points to a different domain ("+defang.Domain(domainOf(p.ReplyToAddr))+")")
	}
	for _, m := range regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`).FindAllString(p.FromName, 2) {
		if registrable(domainOf(m)) != registrable(fromDom) {
			sc.add("Spoofing", 20, "display name contains an e-mail address ("+defang.Domain(m)+") that differs from the real sender")
			break
		}
	}
	if b, ok := det.BrandInName(p.FromName, fromDom); ok {
		extra := ""
		if freeMail[registrable(fromDom)] {
			extra = " using a free mail provider"
		}
		sc.add("Spoofing", 25, "display name impersonates brand \""+b+"\" but the sender domain is "+defang.Domain(fromDom)+extra)
	}
	if fromDom != "" {
		if why, ok := det.LookalikeOf(fromDom); ok {
			sc.add("Spoofing", 30, "sender domain "+defang.Domain(registrable(fromDom))+" is a look-alike ("+why+")")
		} else if b, ok := det.BrandInDomain(fromDom); ok {
			sc.add("Spoofing", 20, "sender domain "+defang.Domain(registrable(fromDom))+" embeds the brand name \""+b+"\"")
		}
		for _, l := range strings.Split(fromDom, ".") {
			if strings.HasPrefix(l, "xn--") {
				sc.add("Spoofing", 10, "sender domain uses internationalised (punycode) characters")
				break
			}
		}
	}

	// ---- links ------------------------------------------------------------------
	seenURL := map[string]bool{}
	for _, l := range p.Links {
		facts, ok := det.analyseURL(l)
		if !ok {
			continue
		}
		key := l.URL
		if seenURL[key] {
			continue
		}
		seenURL[key] = true
		u := URLInfo{Defanged: defang.URL(l.URL), Domain: defang.Domain(facts.Host), Where: l.Where, Flags: facts.Flags}
		// Preserve evidence about how this URL was interpreted. The raw value
		// stays in the source .eml; RawSHA256 binds the record to those bytes.
		an := AnalyzeURL(l.URL)
		u.RawSHA256 = an.RawSHA256
		u.Normalized = an.Normalized
		u.OriginalHost = an.OriginalHost
		u.ParsedHost = an.ParsedHost
		u.Path = an.Path
		u.Query = an.Query
		u.Fragment = an.Fragment
		u.UnicodeChars = an.UnicodeChars
		u.Scripts = an.Scripts
		u.EncodingObservations = an.EncodingObservations
		u.Transformations = an.Transformations
		u.Warnings = an.Warnings
		u.DecodeRounds = an.DecodeRounds
		u.Flags = append(append([]string{}, facts.Flags...), an.Flags...)
		if len(res.URLs) < 300 {
			res.URLs = append(res.URLs, u)
		} else {
			res.URLsOmitted++
		}
		for _, fl := range an.Flags {
			if pts := urlFlagPoints(fl); pts > 0 {
				sc.add("Links", pts, fl+": "+defang.Domain(facts.Host))
			}
		}
		u.Flags = nil
		for _, fl := range facts.Flags {
			txt := fmt.Sprintf("%s: %s", fl, defang.Domain(facts.Host))
			switch {
			case fl == "link-text-mismatch":
				sc.add("Links", 20, "link text shows a different destination than the real target ("+defang.Domain(facts.Host)+")")
			case fl == "ip-address-host":
				sc.add("Links", 12, txt)
			case fl == "credentials-in-url":
				sc.add("Links", 15, txt)
			case fl == "form-action":
				sc.add("Links", 12, "HTML form posts to "+defang.Domain(facts.Host))
			case fl == "url-shortener":
				sc.add("Links", 6, txt)
			case fl == "punycode-host":
				sc.add("Links", 8, txt)
			case fl == "suspicious-tld":
				sc.add("Links", 4, txt)
			case fl == "unusual-port":
				sc.add("Links", 4, txt)
			case strings.HasPrefix(fl, "lookalike-domain"):
				sc.add("Links", 20, "link to look-alike domain "+defang.Domain(facts.Host)+" "+strings.TrimPrefix(fl, "lookalike-domain "))
			case strings.HasPrefix(fl, "brand-in-domain"):
				sc.add("Links", 12, "link domain "+defang.Domain(facts.Host)+" "+fl[len("brand-in-domain "):])
			}
		}
	}

	// ---- attachments -----------------------------------------------------------
	for _, a := range p.Atts {
		at := Attachment{Name: trim(defang.Text(safeName(a.Name)), 120), ContentType: a.CType, Size: a.Size, SHA256: a.SHA256, Skipped: a.Skipped, Flags: attachmentFlags(a)}
		res.Attachments = append(res.Attachments, at)
		label := at.Name
		if label == "" {
			label = "(unnamed " + a.CType + ")"
		}
		label = defang.Text(label)
		for _, f := range at.Flags {
			switch {
			case f == "executable-type":
				sc.add("Attachments", 35, "executable or script attachment: "+label)
			case f == "double-extension":
				sc.add("Attachments", 30, "double file extension: "+label)
			case f == "right-to-left-override-in-name":
				sc.add("Attachments", 30, "file name uses a right-to-left override character: "+label)
			case f == "macro-enabled-document":
				sc.add("Attachments", 30, "macro-enabled Office document: "+label)
			case f == "html-or-script-attachment":
				sc.add("Attachments", 30, "HTML/script attachment (common credential-harvesting vector): "+label)
			case strings.HasPrefix(f, "content-is-"):
				sc.add("Attachments", 25, "file content does not match its name ("+f+"): "+label)
			case strings.HasPrefix(f, "declared-content-type-mismatch"):
				sc.add("Attachments", 10, "declared Content-Type does not match the observed bytes ("+strings.TrimPrefix(f, "declared-content-type-mismatch")+"): "+label)
			case f == "archive":
				sc.add("Attachments", 8, "archive attachment that cannot be inspected safely: "+label)
			}
		}
		if at.Skipped != "" {
			sc.add("Attachments", 3, label+": "+at.Skipped)
		}
	}

	// ---- content ---------------------------------------------------------------
	cats := keywordCategories(p.Subject + "\n" + p.Text)
	if len(cats) > 0 {
		sc.add("Content", 5*len(cats), "pressure/credential/payment wording ("+strings.Join(cats, ", ")+")")
	}
	// BEC pattern: replies are steered to a free mail account while the message
	// pushes payment, urgency or credentials. Each signal alone stays below the
	// Suspicious line; together they are the classic CEO-fraud shape.
	if p.ReplyToAddr != "" && fromDom != "" && len(cats) > 0 {
		if rt := registrable(domainOf(p.ReplyToAddr)); freeMail[rt] && !freeMail[registrable(fromDom)] {
			sc.add("Spoofing", 10, "replies are redirected to a free mail account while the text asks for payment, urgency or credentials")
		}
	}
	if p.MessageID == "" {
		sc.add("Content", 2, "no Message-ID header")
	}

	res.Score, res.Reasons = sc.total()
	res.Verdict = Verdict(res.Score)
	res.Findings = buildFindings(sc.raw, res)
	res.Indicators = indicators(p, res)
	res.assessment = sc.assessment(res)
	return res
}

// dkimTampering reports whether a DKIM failure reason indicates that signed
// content was actually modified, as opposed to an expired signature, a weak
// key, a revoked selector or an oversized l= tag.
func dkimTampering(reason string) bool {
	r := strings.ToLower(reason)
	if strings.Contains(r, "body length tag exceeds body") {
		return false
	}
	return strings.Contains(r, "body hash did not verify") || strings.Contains(r, "headers were modified")
}

// assessment enriches the shared factors with the rule catalogue's severity,
// confidence and defanged evidence. It never changes the numeric score.
func (s *scorer) assessment(r *Result) *scoring.RiskAssessment {
	a := s.engine.Assessment()
	a.Subject = scoring.Subject{Kind: "email", ID: r.ID, Name: r.Subject}
	for i := range a.Factors {
		f := &a.Factors[i]
		if f.IsCap() {
			continue
		}
		f.Display = fmt.Sprintf("+%d %s: %s", f.Points, f.Category, f.Text)
		for _, m := range ruleCatalog {
			if !strings.Contains(f.Text, m.match) {
				continue
			}
			f.Code = m.id
			f.Severity = scoring.ParseSeverity(m.severity)
			f.Confidence = scoring.ParseConfidence(m.confidence)
			group := groupOf[f.Category]
			for _, v := range findingEvidence(f.Text, r) {
				f.Evidence = append(f.Evidence, scoring.NewEvidence("message", sourceFor(group, f.Text, r), v))
			}
			break
		}
	}
	a.Confidence, a.ConfidenceScore = scoring.MergeConfidence(a.Factors)
	allEvidence := make([]scoring.Evidence, 0)
	for _, f := range a.Factors {
		allEvidence = append(allEvidence, f.Evidence...)
	}
	a.Evidence = scoring.MergeEvidence(allEvidence)
	a.Verdict = r.Verdict
	switch r.Verdict {
	case VerdictPhishing:
		a.Severity, a.Level = scoring.SeverityHigh, "high"
	case VerdictSuspicious:
		a.Severity, a.Level = scoring.SeverityMedium, "medium"
	default:
		a.Severity = scoring.SeverityForScore(r.Score)
		a.Level = string(a.Severity)
	}
	a.Explanation = scoring.BuildExplanation(a)
	return &a
}

// indicators builds the IOC list: defanged for display, hashed for matching.
func indicators(p *parsed, r *Result) []Indicator {
	var out []Indicator
	seen := map[string]bool{}
	add := func(typ, raw, display string) {
		if raw == "" {
			return
		}
		k := typ + "|" + raw
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, Indicator{Type: typ, Value: display, Hash: sha(typ + ":" + raw)})
	}
	if p.SendingIP != "" {
		add("ip", p.SendingIP, defang.Domain(p.SendingIP))
	}
	if d := domainOf(p.ReturnPath); d != "" {
		add("rp-domain", registrable(d), defang.Domain(registrable(d)))
	}
	if d := domainOf(p.FromAddr); d != "" {
		add("from-domain", registrable(d), defang.Domain(registrable(d)))
	}
	add("email", p.FromAddr, defang.Domain(p.FromAddr))
	if ns := NormalizeSubject(p.Subject); len(ns) >= 8 {
		add("subject", ns, defang.Text(ns))
	}
	for _, l := range p.Links {
		f, ok := (&Detector{}).urlHost(l)
		if !ok {
			continue
		}
		add("url", strings.ToLower(l.URL), defang.URL(l.URL))
		if !benignClusterDomains[registrable(f)] {
			add("url-domain", registrable(f), defang.Domain(registrable(f)))
		}
	}
	for _, a := range r.Attachments {
		if a.SHA256 != "" {
			add("sha256", a.SHA256, a.SHA256)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Value < out[j].Value
	})
	return out
}
