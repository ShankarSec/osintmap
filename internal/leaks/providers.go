package leaks

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"osintmap/internal/collect"
	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

const maxEmailMatches = 100 // per provider: keeps reports readable

func noRetry() *int { n := 0; return &n }

func statusErr(err error) (int, bool) {
	var se *collect.StatusError
	if errors.As(err, &se) {
		return se.Code, true
	}
	return 0, false
}

// ---- Hudson Rock Cavalier (free OSINT endpoint) ----------------------------

// HudsonRock queries the free Cavalier "search by domain" endpoint, which
// reports how many employee / customer credentials appear in infostealer logs.
type HudsonRock struct {
	HTTP *collect.HTTP
	Base string // default https://cavalier.hudsonrock.com
}

func (HudsonRock) Name() string { return "hudsonrock" }

func (p HudsonRock) Query(ctx context.Context, t Target) (Result, error) {
	base := strings.TrimRight(orDefault(p.Base, "https://cavalier.hudsonrock.com"), "/")
	u := base + "/api/json/v2/osint-tools/search-by-domain?domain=" + url.QueryEscape(t.Domain)
	body, id, err := p.HTTP.GetOpts(ctx, p.Name(), u, collect.Opts{Retries: noRetry(), Sensitive: true})
	res := Result{Evidence: nonEmpty(id)}
	if err != nil {
		if code, ok := statusErr(err); ok && code == 429 {
			return res, ErrRateLimited
		}
		return res, err
	}
	// An error object ({"error":"..."}) or an unrelated JSON document must not
	// decode into "all zeros", which would be reported as "no leaks found".
	if err := requireKeys(body, "total", "employees", "users", "third_parties"); err != nil {
		return res, err
	}
	var d struct {
		Total        flexInt `json:"total"`
		Employees    flexInt `json:"employees"`
		Users        flexInt `json:"users"`
		ThirdParties flexInt `json:"third_parties"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return res, fmt.Errorf("unexpected response format: %w", err)
	}
	add := func(n flexInt, sev, title, detail string) {
		if n > 0 {
			res.Matches = append(res.Matches, model.LeakMatch{Kind: "infostealer", Subject: t.Domain, Asset: t.Domain,
				Title: title, Count: int(n), Severity: sev, Detail: detail})
		}
	}
	add(d.Employees, model.SevHigh, "Employee credentials found in infostealer logs",
		"Machines infected with credential-stealing malware held logins for this domain's staff.")
	add(d.Users, model.SevMedium, "Customer/user credentials found in infostealer logs",
		"Infected devices of customers or users held logins for this domain's services.")
	add(d.ThirdParties, model.SevLow, "Third-party credentials referencing this domain found in infostealer logs", "")
	return res, nil
}

// requireKeys fails unless body is a JSON object holding at least one of keys.
func requireKeys(body []byte, keys ...string) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return fmt.Errorf("unexpected response format: %w", err)
	}
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return nil
		}
	}
	return fmt.Errorf("unexpected response format: none of the expected fields %v present", keys)
}

// maxFlexInt bounds counts taken from a third party (a huge or negative value
// is a broken or hostile response, not a leak count).
const maxFlexInt = 1 << 31

// flexInt accepts 12, "12" and 12.0; null is 0. Anything else (negative,
// non-numeric, absurdly large) is an error so the provider is reported as
// failed instead of silently "clean".
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var n float64
	if err := json.Unmarshal(b, &n); err != nil {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("count is neither number nor string: %w", err)
		}
		if _, err := fmt.Sscan(s, &n); err != nil {
			return fmt.Errorf("count %q is not numeric", s)
		}
	}
	if !(n >= 0 && n <= maxFlexInt) { // also rejects NaN
		return fmt.Errorf("count %v out of range", n)
	}
	*f = flexInt(n)
	return nil
}

// ---- ProxyNova COMB search -------------------------------------------------

// ProxyNova searches the public "Compilation of Many Breaches" index. The API
// returns "email:password" lines: the part after the first colon is discarded
// immediately and never stored.
type ProxyNova struct {
	HTTP *collect.HTTP
	Base string // default https://api.proxynova.com
}

func (ProxyNova) Name() string { return "proxynova" }

func (p ProxyNova) Query(ctx context.Context, t Target) (Result, error) {
	base := strings.TrimRight(orDefault(p.Base, "https://api.proxynova.com"), "/")
	u := base + "/comb?start=0&limit=100&query=" + url.QueryEscape("@"+t.Domain)
	body, id, err := p.HTTP.GetOpts(ctx, p.Name(), u, collect.Opts{Retries: noRetry(), Sensitive: true})
	res := Result{Evidence: nonEmpty(id)}
	if err != nil {
		if code, ok := statusErr(err); ok && code == 429 {
			return res, ErrRateLimited
		}
		return res, err
	}
	if err := requireKeys(body, "count", "lines"); err != nil {
		return res, err
	}
	var d struct {
		Count flexInt  `json:"count"`
		Lines []string `json:"lines"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return res, fmt.Errorf("unexpected response format: %w", err)
	}
	set := map[string]bool{}
	for _, line := range d.Lines {
		addr := line
		if i := strings.IndexAny(line, ":;|, \t"); i >= 0 {
			addr = line[:i] // everything from the separator on (the password) is dropped
		}
		addr = strings.ToLower(strings.TrimSpace(addr))
		if validEmail(addr) && inDomain(addr[strings.LastIndexByte(addr, '@')+1:], t.Domain) {
			set[addr] = true
		}
	}
	d.Lines = nil // let the secrets go
	addrs := make([]string, 0, len(set))
	for a := range set {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	res.Emails = addrs
	for i, a := range addrs {
		if i >= maxEmailMatches {
			break
		}
		res.Matches = append(res.Matches, model.LeakMatch{Kind: "credential-exposure", Subject: a, Asset: t.Domain,
			Title: "E-mail address appears in a public combo list (COMB)", Severity: model.SevHigh,
			Detail: "The address was found alongside a password in a public credential compilation. The password is not stored by osintmap."})
	}
	if int(d.Count) > len(addrs) && len(addrs) > 0 {
		res.Matches = append(res.Matches, model.LeakMatch{Kind: "listed", Subject: t.Domain, Asset: t.Domain,
			Title: "More combo-list entries exist than were returned", Count: int(d.Count), Severity: model.SevInfo,
			Detail: "Only the first page of results is inspected to stay within free-tier limits."})
	}
	return res, nil
}

// ---- Local offline list ----------------------------------------------------

// Local matches against a breach list you keep on disk (one entry per line:
// an address, a domain, or "address:anything"; # starts a comment). It makes
// no network request at all.
type Local struct {
	Path     string
	Evidence *evidence.Log
}

func (Local) Name() string { return "local" }

func (p Local) Query(ctx context.Context, t Target) (Result, error) {
	var res Result
	if p.Path == "" {
		return res, ErrSkipped
	}
	f, err := os.Open(p.Path)
	if err != nil {
		return res, err
	}
	defer f.Close()
	hosts := map[string]bool{}
	for _, h := range t.Hosts {
		hosts[strings.ToLower(h)] = true
	}
	hosts[t.Domain] = true
	emails := map[string]bool{}
	var hostHits []string
	h := sha256New()
	sc := bufio.NewScanner(newTee(f, h))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	n := 0
	for sc.Scan() {
		if n++; n%4096 == 0 && ctx.Err() != nil {
			return res, ctx.Err()
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tok := line
		if i := strings.IndexAny(line, ":;|, \t"); i >= 0 {
			tok = line[:i] // drop anything after the identifier (passwords, hashes)
		}
		tok = strings.ToLower(tok)
		if i := strings.LastIndexByte(tok, '@'); i > 0 {
			if validEmail(tok) && inDomain(tok[i+1:], t.Domain) {
				emails[tok] = true
			}
		} else if hosts[tok] {
			hostHits = append(hostHits, tok)
		}
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	if p.Evidence != nil {
		res.Evidence = []string{p.Evidence.Add(model.Evidence{Kind: "file", Source: p.Name(), Target: p.Path,
			Status: "ok", Bytes: int(h.n), SHA256: h.sum(), Note: "local breach list streamed and hashed"})}
	}
	addrs := make([]string, 0, len(emails))
	for e := range emails {
		addrs = append(addrs, e)
	}
	sort.Strings(addrs)
	res.Emails = addrs
	for i, a := range addrs {
		if i >= maxEmailMatches {
			break
		}
		res.Matches = append(res.Matches, model.LeakMatch{Kind: "breach", Subject: a, Asset: t.Domain,
			Title: "E-mail address found in your local breach list", Severity: model.SevHigh})
	}
	sort.Strings(hostHits)
	for i, hh := range hostHits {
		if i > 0 && hostHits[i-1] == hh {
			continue
		}
		res.Matches = append(res.Matches, model.LeakMatch{Kind: "listed", Subject: hh, Asset: hh,
			Title: "Host is listed in your local breach list", Severity: model.SevMedium})
	}
	return res, nil
}

// ---- Have I Been Pwned (optional, needs an API key) ------------------------

// HIBP uses the Have I Been Pwned v3 API. It needs a paid key
// (config api_keys.hibp). The domain search works for domains you have
// verified with HIBP; otherwise the provider falls back to checking the
// known addresses one by one.
type HIBP struct {
	HTTP *collect.HTTP
	Key  string
	Base string // default https://haveibeenpwned.com
}

func (HIBP) Name() string { return "hibp" }

const hibpMaxAccounts = 25

func (p HIBP) Query(ctx context.Context, t Target) (Result, error) {
	var res Result
	if p.Key == "" {
		return res, ErrSkipped
	}
	base := strings.TrimRight(orDefault(p.Base, "https://haveibeenpwned.com"), "/")
	hdr := map[string]string{"hibp-api-key": p.Key, "Accept": "application/json"}
	opts := collect.Opts{Headers: hdr, Retries: noRetry(), Sensitive: true}

	body, id, err := p.HTTP.GetOpts(ctx, p.Name(), base+"/api/v3/breacheddomain/"+url.PathEscape(t.Domain), opts)
	if id != "" {
		res.Evidence = append(res.Evidence, id)
	}
	switch code, isStatus := statusErr(err); {
	case err == nil:
		var d map[string][]string
		if err := json.Unmarshal(body, &d); err != nil {
			return res, fmt.Errorf("unexpected response format: %w", err)
		}
		aliases := make([]string, 0, len(d))
		for a := range d {
			aliases = append(aliases, a)
		}
		sort.Strings(aliases)
		for i, a := range aliases {
			if i >= maxEmailMatches {
				break
			}
			addr := strings.ToLower(a + "@" + t.Domain)
			res.Emails = append(res.Emails, addr)
			sort.Strings(d[a])
			res.Matches = append(res.Matches, model.LeakMatch{Kind: "breach", Subject: addr, Asset: t.Domain,
				Title: "E-mail address found in known data breaches", Count: len(d[a]), Severity: model.SevHigh,
				Detail: "Breaches: " + strings.Join(d[a], ", ")})
		}
		return res, nil
	case isStatus && code == 429:
		return res, ErrRateLimited
	case isStatus && (code == 401 || code == 403 || code == 404):
		// domain not verified (or key not allowed): per-account fallback below
	default:
		return res, err
	}
	for i, e := range t.Emails {
		if i >= hibpMaxAccounts {
			break
		}
		b, id, err := p.HTTP.GetOpts(ctx, p.Name(), base+"/api/v3/breachedaccount/"+url.PathEscape(e)+"?truncateResponse=true", opts)
		if id != "" {
			res.Evidence = append(res.Evidence, id)
		}
		if code, ok := statusErr(err); ok {
			if code == 404 {
				continue // not pwned
			}
			if code == 429 {
				return res, ErrRateLimited
			}
		}
		if err != nil {
			return res, err
		}
		var names []struct{ Name string }
		if json.Unmarshal(b, &names) != nil || len(names) == 0 {
			continue
		}
		var list []string
		for _, n := range names {
			list = append(list, n.Name)
		}
		sort.Strings(list)
		res.Matches = append(res.Matches, model.LeakMatch{Kind: "breach", Subject: e, Asset: t.Domain,
			Title: "E-mail address found in known data breaches", Count: len(list), Severity: model.SevHigh,
			Detail: "Breaches: " + strings.Join(list, ", ")})
	}
	return res, nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
