package auth

import (
	"context"
	"net"
	"strconv"
	"strings"

	"osintmap/internal/defang"
	"osintmap/internal/scoring"
)

// SPFResult is the RFC 7208 result vocabulary, in lower case so it can be
// compared directly with Authentication-Results values.
type SPFResult string

const (
	SPFPass      SPFResult = "pass"
	SPFFail      SPFResult = "fail"
	SPFSoftFail  SPFResult = "softfail"
	SPFNeutral   SPFResult = "neutral"
	SPFNone      SPFResult = "none"
	SPFPermError SPFResult = "permerror"
	SPFTempError SPFResult = "temperror"
)

// SPFInput is the envelope information SPF authorises: the connecting IP and
// the domain claimed at SMTP MAIL FROM (HELO is used when MAIL FROM is empty).
type SPFInput struct {
	IP     net.IP
	Domain string
	HELO   string
}

// SPFOutcome is an independent SPF evaluation of one message. Record and
// Explanation are defanged before they leave this package.
type SPFOutcome struct {
	Result      SPFResult `json:"result"`
	Domain      string    `json:"domain"` // defanged
	Record      string    `json:"record,omitempty"`
	Mechanism   string    `json:"mechanism,omitempty"`
	Explanation string    `json:"explanation"`
	DNSQueries  int       `json:"dns_queries"`
	Error       string    `json:"error,omitempty"`
}

// EvaluateSPF evaluates SPF with a hard bound on DNS work. It never uses the
// network unless the caller injects a Resolver.
func EvaluateSPF(ctx context.Context, in SPFInput, r Resolver) SPFOutcome {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	o := evaluateSPF(ctx, in, r, &budget{})
	o.Domain = defang.Domain(o.Domain)
	o.Record = defang.Text(o.Record)
	o.Explanation = defang.Text(o.Explanation)
	return o
}

func evaluateSPF(ctx context.Context, in SPFInput, r Resolver, b *budget) SPFOutcome {
	d := normalizeDomain(in.Domain)
	if d == "" {
		d = normalizeDomain(in.HELO)
	}
	out := SPFOutcome{Domain: d}
	if r == nil || in.IP == nil || d == "" {
		out.Result = SPFNone
		out.Explanation = "no connecting IP, envelope domain or DNS resolver was available for SPF"
		return out
	}
	if err := ctx.Err(); err != nil {
		out.Result = SPFTempError
		out.Explanation = "SPF evaluation stopped: " + err.Error()
		out.Error = err.Error()
		return out
	}
	txt, err := r.LookupTXT(ctx, d)
	if err != nil {
		out.Result = SPFTempError
		out.Explanation = "SPF DNS lookup failed: " + err.Error()
		out.Error = err.Error()
		return out
	}
	out.DNSQueries = b.queries
	var records []string
	for _, t := range txt {
		clean := strings.Join(strings.Fields(t), " ")
		if strings.HasPrefix(strings.ToLower(clean), "v=spf1") {
			records = append(records, clean)
		}
	}
	switch len(records) {
	case 0:
		out.Result = SPFNone
		out.Explanation = "the domain publishes no SPF policy"
		return out
	case 1:
	default:
		out.Result = SPFPermError
		out.Explanation = "multiple SPF records published; RFC 7208 requires exactly one"
		return out
	}
	out.Record = records[0]

	terms, redirect, exp, malformed := parseSPF(records[0])
	if malformed {
		out.Result = SPFPermError
		out.Explanation = "the SPF record could not be parsed"
		return out
	}
	for _, t := range terms {
		if err := ctx.Err(); err != nil {
			out.Result = SPFTempError
			out.Error = err.Error()
			out.Explanation = "SPF evaluation stopped: " + err.Error()
			return out
		}
		res, matched, errCode, wasVoid := evalSPFTerm(ctx, in, r, b, t)
		if wasVoid && b.void() {
			out.DNSQueries = b.queries
			out.Result = SPFPermError
			out.Explanation = "too many void DNS lookups in the SPF record"
			return out
		}
		if errCode != "" {
			out.DNSQueries = b.queries
			out.Result = SPFResult(errCode)
			out.Explanation = "SPF evaluation could not complete: " + errCode
			out.Error = errCode
			return out
		}
		if !matched {
			continue
		}
		_ = res
		out.Result = qualifierResult(t.qualifier)
		out.Mechanism = t.String()
		out.Explanation = spfExplanation(out.Result, out.Mechanism, t.qualifier)
		out.DNSQueries = b.queries
		if exp != "" {
			out.Explanation = expandExplanation(ctx, r, b, exp, in, d, out.Explanation)
		}
		return out
	}

	if redirect != "" {
		b.depth++
		sub := evaluateSPF(ctx, SPFInput{IP: in.IP, Domain: redirect}, r, b)
		out.DNSQueries = b.queries
		switch sub.Result {
		case SPFPass, SPFFail, SPFSoftFail, SPFNeutral:
			out.Result = sub.Result
			out.Mechanism = "redirect=" + normalizeDomain(redirect)
			out.Explanation = spfExplanation(out.Result, out.Mechanism, '+')
		case SPFTempError, SPFPermError:
			out.Result = sub.Result
			out.Explanation = "SPF redirect could not be evaluated: " + string(sub.Result)
			out.Error = sub.Error
		default:
			out.Result = SPFPermError
			out.Explanation = "SPF redirect produced no policy"
		}
		if exp != "" && (out.Result == SPFFail || out.Result == SPFSoftFail) {
			out.Explanation = expandExplanation(ctx, r, b, exp, in, d, out.Explanation)
		}
		return out
	}

	out.Result = SPFNeutral
	out.Explanation = "the SPF record has no matching mechanism (implicit neutral)"
	out.DNSQueries = b.queries
	return out
}

type spfTerm struct {
	qualifier byte
	name      string
	value     string
	cidr      string
}

func (t spfTerm) String() string {
	q := string(t.qualifier)
	if q == "+" {
		q = ""
	}
	s := q + t.name
	if t.value != "" {
		s += ":" + t.value
	}
	if t.cidr != "" {
		s += "/" + t.cidr
	}
	return s
}

func parseSPF(record string) (terms []spfTerm, redirect, exp string, malformed bool) {
	fields := strings.Fields(record)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		return nil, "", "", true
	}
	seenRedirect, seenExp := false, false
	for _, token := range fields[1:] {
		if token == "" || strings.HasPrefix(token, "#") {
			continue
		}
		if i := strings.IndexByte(token, '='); i >= 0 {
			key, val := strings.ToLower(token[:i]), token[i+1:]
			switch key {
			case "redirect":
				if seenRedirect || val == "" {
					return nil, "", "", true
				}
				seenRedirect, redirect = true, val
			case "exp":
				if seenExp || val == "" {
					return nil, "", "", true
				}
				seenExp, exp = true, val
			default:
				// Unknown modifiers are ignored, as required by RFC 7208.
			}
			continue
		}
		t := spfTerm{qualifier: '+'}
		if strings.ContainsAny(token[:1], "+-~?") {
			t.qualifier = token[0]
			token = token[1:]
		}
		if token == "" {
			return nil, "", "", true
		}
		parts := strings.SplitN(token, ":", 2)
		t.name = strings.ToLower(parts[0])
		if len(parts) == 2 {
			v := parts[1]
			if j := strings.LastIndexByte(v, '/'); j >= 0 {
				t.value, t.cidr = v[:j], v[j+1:]
			} else {
				t.value = v
			}
		}
		switch t.name {
		case "all":
		case "ip4", "ip6", "a", "mx", "ptr", "exists", "include":
			// BUG-012: RFC 7208 requires a value for ip4/ip6 as well as for
			// exists/include. Without it, evalSPFIP substituted the connecting
			// IP itself and "v=spf1 ip4 -all" passed every sender.
			if t.value == "" && (t.name == "exists" || t.name == "include" || t.name == "ip4" || t.name == "ip6") {
				return nil, "", "", true
			}
		default:
			return nil, "", "", true
		}
		terms = append(terms, t)
	}
	return terms, redirect, exp, false
}

func qualifierResult(q byte) SPFResult {
	switch q {
	case '-':
		return SPFFail
	case '~':
		return SPFSoftFail
	case '?':
		return SPFNeutral
	default:
		return SPFPass
	}
}

// evalSPFTerm returns (result, matched, errorCode, voidLookup).
func evalSPFTerm(ctx context.Context, in SPFInput, r Resolver, b *budget, t spfTerm) (SPFResult, bool, string, bool) {
	switch t.name {
	case "all":
		return qualifierResult(t.qualifier), true, "", false
	case "ip4", "ip6":
		return evalSPFIP(t, in)
	case "a":
		return evalSPFLookup(ctx, in, r, b, hostOr(t.value, in.Domain), t.cidr, t.qualifier)
	case "mx":
		return evalSPFMX(ctx, in, r, b, hostOr(t.value, in.Domain), t.cidr, t.qualifier)
	case "ptr":
		return evalSPFPTR(ctx, in, r, b, t.qualifier)
	case "exists":
		return evalSPFExists(ctx, in, r, b, hostOr(t.value, in.Domain), t.qualifier)
	case "include":
		if !b.spend() {
			return "", false, string(SPFPermError), false
		}
		sub := evaluateSPF(ctx, SPFInput{IP: in.IP, Domain: t.value}, r, b)
		switch sub.Result {
		case SPFPass:
			return qualifierResult(t.qualifier), true, "", false
		case SPFFail, SPFSoftFail, SPFNeutral:
			return "", false, "", false
		case SPFTempError:
			return "", false, string(SPFTempError), false
		default:
			return "", false, string(SPFPermError), false
		}
	}
	return "", false, string(SPFPermError), false
}

func hostOr(v, fallback string) string {
	if v != "" {
		return normalizeDomain(v)
	}
	return normalizeDomain(fallback)
}

func evalSPFIP(t spfTerm, in SPFInput) (SPFResult, bool, string, bool) {
	if t.name == "ip4" && in.IP.To4() == nil {
		return "", false, "", false
	}
	if t.name == "ip6" && in.IP.To4() != nil {
		return "", false, "", false
	}
	raw := t.value
	if raw == "" {
		raw = in.IP.String()
	}
	bits := t.cidr
	if strings.Contains(raw, "/") {
		p := strings.SplitN(raw, "/", 2)
		raw, bits = p[0], p[1]
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return "", false, string(SPFPermError), false
	}
	maxBits := 128
	if t.name == "ip4" {
		ip = ip.To4()
		if ip == nil {
			return "", false, "", false
		}
		maxBits, bits = 32, "32"
		if t.cidr != "" {
			bits = t.cidr
		}
	} else if bits == "" {
		bits = "128"
	}
	n, err := parsePrefix(ip, bits, maxBits)
	if err != nil {
		return "", false, string(SPFPermError), false
	}
	check := in.IP
	if t.name == "ip4" {
		check = check.To4()
	} else {
		check = check.To16()
	}
	if check != nil && n.Contains(check) {
		return qualifierResult(t.qualifier), true, "", false
	}
	return "", false, "", false
}

func parsePrefix(ip net.IP, bits string, maxBits int) (*net.IPNet, error) {
	n, err := strconv.Atoi(bits)
	if err != nil || n < 0 || n > maxBits {
		return nil, &spfError{"prefix out of range"}
	}
	if maxBits == 32 {
		ip = ip.To4()
	}
	mask := net.CIDRMask(n, maxBits)
	if mask == nil || ip == nil {
		return nil, &spfError{"bad prefix"}
	}
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}, nil
}

type spfError struct{ msg string }

func (e *spfError) Error() string { return e.msg }

func ipMatches(needle, candidate net.IP, cidr string) (bool, bool) {
	if cidr == "" {
		return needle.Equal(candidate), false
	}
	maxBits := 128
	c := candidate
	if candidate.To4() != nil {
		maxBits, c = 32, candidate.To4()
	}
	n, err := parsePrefix(c, cidr, maxBits)
	if err != nil {
		return false, true
	}
	return n.Contains(needle), false
}

func evalSPFLookup(ctx context.Context, in SPFInput, r Resolver, b *budget, host, cidr string, q byte) (SPFResult, bool, string, bool) {
	if !b.spend() {
		return "", false, string(SPFPermError), false
	}
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return "", false, string(SPFTempError), false
	}
	if len(ips) == 0 {
		return "", false, "", true
	}
	for _, ip := range ips {
		match, bad := ipMatches(in.IP, ip, cidr)
		if bad {
			return "", false, string(SPFPermError), false
		}
		if match {
			return qualifierResult(q), true, "", false
		}
	}
	return "", false, "", false
}

func evalSPFMX(ctx context.Context, in SPFInput, r Resolver, b *budget, host, cidr string, q byte) (SPFResult, bool, string, bool) {
	if !b.spend() {
		return "", false, string(SPFPermError), false
	}
	mxs, err := r.LookupMX(ctx, host)
	if err != nil {
		return "", false, string(SPFTempError), false
	}
	if len(mxs) == 0 {
		return "", false, "", true
	}
	limit := len(mxs)
	if limit > 10 {
		limit = 10
	}
	for i := 0; i < limit; i++ {
		if !b.spend() {
			return "", false, string(SPFPermError), false
		}
		ips, err := r.LookupIP(ctx, "ip", normalizeDomain(mxs[i].Host))
		if err != nil {
			return "", false, string(SPFTempError), false
		}
		for _, ip := range ips {
			match, bad := ipMatches(in.IP, ip, cidr)
			if bad {
				return "", false, string(SPFPermError), false
			}
			if match {
				return qualifierResult(q), true, "", false
			}
		}
	}
	return "", false, "", false
}

func evalSPFPTR(ctx context.Context, in SPFInput, r Resolver, b *budget, q byte) (SPFResult, bool, string, bool) {
	if !b.spend() {
		return "", false, string(SPFPermError), false
	}
	names, err := r.LookupAddr(ctx, in.IP.String())
	if err != nil {
		return "", false, string(SPFTempError), false
	}
	if len(names) == 0 {
		return "", false, "", true
	}
	target := normalizeDomain(in.Domain)
	limit := len(names)
	if limit > 10 {
		limit = 10
	}
	for i := 0; i < limit; i++ {
		name := normalizeDomain(names[i])
		if name != target && !strings.HasSuffix(name, "."+target) {
			continue
		}
		if !b.spend() {
			return "", false, string(SPFPermError), false
		}
		ips, err := r.LookupIP(ctx, "ip", name)
		if err != nil {
			return "", false, string(SPFTempError), false
		}
		for _, ip := range ips {
			if in.IP.Equal(ip) {
				return qualifierResult(q), true, "", false
			}
		}
	}
	return "", false, "", false
}

func evalSPFExists(ctx context.Context, in SPFInput, r Resolver, b *budget, host string, q byte) (SPFResult, bool, string, bool) {
	if !b.spend() {
		return "", false, string(SPFPermError), false
	}
	ips, err := r.LookupIP(ctx, "ip4", host)
	if err != nil {
		return "", false, string(SPFTempError), false
	}
	if len(ips) == 0 {
		return "", false, "", true
	}
	return qualifierResult(q), true, "", false
}

func spfExplanation(res SPFResult, mechanism string, q byte) string {
	switch res {
	case SPFPass:
		return "the connecting IP is authorised by SPF mechanism " + mechanism
	case SPFFail:
		if q == '-' {
			return "sender IP not authorised: the SPF policy explicitly failed mechanism " + mechanism
		}
		return "the SPF policy failed for the connecting IP (" + mechanism + ")"
	case SPFSoftFail:
		return "the SPF policy soft-failed for the connecting IP (" + mechanism + ")"
	case SPFNeutral:
		return "the SPF policy makes no assertion about the connecting IP (" + mechanism + ")"
	case SPFTempError:
		return "SPF could not be evaluated because of a transient DNS error"
	default:
		return "the SPF policy could not be evaluated (" + mechanism + ")"
	}
}

// expandExplanationText implements the small, safe subset of RFC 7208 §6.2
// needed for exp= records. Unknown macros expand to the empty string.
func expandExplanationText(s string, in SPFInput, d string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '%' && s[i+1] == '%' {
			b.WriteByte('%')
			i += 2
			continue
		}
		if s[i] == '%' && i+1 < len(s) && s[i+1] == '{' {
			if j := strings.IndexByte(s[i:], '}'); j > 0 {
				b.WriteString(expandMacro(s[i:i+j+1], in, d))
				i += j + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func expandMacro(m string, in SPFInput, d string) string {
	body := m[2 : len(m)-1]
	if body == "" {
		return ""
	}
	delim := "."
	digits := ""
	if body[0] >= '1' && body[0] <= '9' {
		digits = body[:1]
		body = body[1:]
		if body != "" && strings.ContainsRune(".-_+=/:,@", rune(body[0])) {
			delim = body[:1]
			body = body[1:]
		}
	}
	var v string
	switch body {
	case "i":
		v = in.IP.String()
	case "s":
		v = in.Domain
	case "l":
		if i := strings.IndexByte(in.Domain, '@'); i >= 0 {
			v = in.Domain[:i]
		}
	case "d", "v":
		v = d
	case "h":
		if i := strings.IndexByte(in.Domain, '@'); i >= 0 {
			v = in.Domain[i+1:]
		} else {
			v = d
		}
	case "p":
		v = "unknown"
	default:
		return ""
	}
	if digits != "" {
		if n, _ := strconv.Atoi(digits); n > 0 && n < len(v) {
			v = v[:n]
		}
	}
	return strings.ReplaceAll(v, ".", delim)
}

func expandExplanation(ctx context.Context, r Resolver, b *budget, host string, in SPFInput, d, fallback string) string {
	host = normalizeDomain(expandExplanationText(host, in, d))
	if host == "" || b.queries >= MaxDNSQueries {
		return fallback
	}
	txt, err := r.LookupTXT(ctx, host)
	if err != nil || len(txt) == 0 {
		return fallback
	}
	s := expandExplanationText(strings.Join(strings.Fields(txt[0]), " "), in, d)
	if s == "" {
		return fallback
	}
	return s
}

// RiskFactor converts the outcome into the shared scoring vocabulary. All new
// detections use this path; no parallel scoring type is introduced.
func (o SPFOutcome) RiskFactor() scoring.RiskFactor {
	points, sev, conf := 0, scoring.SeverityInfo, scoring.ConfidenceHigh
	switch o.Result {
	case SPFFail:
		points, sev = 15, scoring.SeverityMedium
	case SPFSoftFail:
		points, sev = 8, scoring.SeverityLow
	case SPFPermError, SPFTempError:
		points, sev, conf = 4, scoring.SeverityLow, scoring.ConfidenceMedium
	case SPFNeutral:
		points = 2
	}
	return scoring.RiskFactor{
		Code:      "AUTH-SPF-" + strings.ToUpper(string(o.Result)),
		Category:  "Authentication",
		RawPoints: points, Points: points,
		Severity: sev, Confidence: conf,
		Text:        "SPF " + string(o.Result),
		Explanation: o.Explanation,
		Evidence: []scoring.Evidence{
			scoring.NewEvidence("dns", "dns:TXT:"+o.Domain, o.Record),
			scoring.NewEvidence("auth", "header:Authentication-Results", "spf="+string(o.Result)),
		},
	}
}
