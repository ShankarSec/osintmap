package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Found is one hostname reported by a passive source.
type Found struct {
	Name           string
	FirstSeen      time.Time
	LatestNotAfter time.Time
	Issuer         string
	CertCount      int
	IPs            []string
}

// PartialError is returned together with the names a source DID collect when
// the collection is known to be incomplete. Callers keep the data and record
// the reason; it must never be presented as a complete result.
type PartialError struct{ Reason string }

func (e *PartialError) Error() string { return "partial result: " + e.Reason }

// maxCertSpotterPages bounds pagination; reaching it is reported as partial.
const maxCertSpotterPages = 5

// Source is a passive subdomain source (no traffic ever reaches the target).
type Source interface {
	Name() string
	Fetch(ctx context.Context, h *HTTP, domain string) (found []Found, evidenceIDs []string, err error)
}

var nameRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$`)

// CleanName normalises a hostname from a source and keeps only names that
// belong to domain.
func CleanName(raw, domain string) (string, bool) {
	n := strings.ToLower(strings.TrimSpace(raw))
	n = strings.TrimSuffix(n, ".")
	n = strings.TrimPrefix(n, "*.")
	if n == "" || strings.ContainsAny(n, "*@ /\\") || strings.Contains(n, "..") || len(n) > 253 {
		return "", false
	}
	if n != domain && !strings.HasSuffix(n, "."+domain) {
		return "", false
	}
	if !nameRe.MatchString(n) {
		return "", false
	}
	return n, true
}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, l := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// aggregator merges repeated sightings of the same name.
type aggregator map[string]*Found

func (a aggregator) add(name string, first, notAfter time.Time, issuer string, certs int, ips ...string) {
	f := a[name]
	if f == nil {
		f = &Found{Name: name}
		a[name] = f
	}
	if !first.IsZero() && (f.FirstSeen.IsZero() || first.Before(f.FirstSeen)) {
		f.FirstSeen = first
	}
	if !notAfter.IsZero() && notAfter.After(f.LatestNotAfter) {
		f.LatestNotAfter = notAfter
		if issuer != "" {
			f.Issuer = issuer
		}
	}
	f.CertCount += certs
	f.IPs = uniqSorted(append(f.IPs, ips...))
}

func (a aggregator) list() []Found {
	out := make([]Found, 0, len(a))
	for _, f := range a {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// NewSources builds sources by name: crtsh, certspotter, otx, hackertarget.
func NewSources(names []string) ([]Source, error) {
	var out []Source
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		switch n {
		case "crtsh", "crt.sh":
			out = append(out, CrtSh{})
		case "certspotter":
			out = append(out, CertSpotter{})
		case "otx", "alienvault":
			out = append(out, OTX{})
		case "hackertarget":
			out = append(out, HackerTarget{})
		default:
			return nil, fmt.Errorf("unknown source %q (available: crtsh, certspotter, otx, hackertarget)", n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no sources selected")
	}
	return out, nil
}

func baseOr(b, def string) string {
	if b == "" {
		b = def
	}
	return strings.TrimRight(b, "/")
}

// ---- crt.sh -------------------------------------------------------------

type CrtSh struct{ Base string }

func (CrtSh) Name() string { return "crtsh" }

type crtRow struct {
	IssuerName string `json:"issuer_name"`
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	NotBefore  string `json:"not_before"`
	NotAfter   string `json:"not_after"`
}

// validateJSONArray accepts only a complete JSON array (possibly empty).
// A truncated or HTML body fails here, before it can be cached.
func validateJSONArray(body []byte) error {
	b := bytes.TrimSpace(body)
	if len(b) == 0 || b[0] != '[' {
		return fmt.Errorf("not a JSON array (service error page?)")
	}
	if !json.Valid(b) {
		return fmt.Errorf("incomplete or malformed JSON (truncated response?)")
	}
	return nil
}

func validateJSONObject(body []byte) error {
	b := bytes.TrimSpace(body)
	if len(b) == 0 || b[0] != '{' || !json.Valid(b) {
		return fmt.Errorf("not a complete JSON object (service error page?)")
	}
	return nil
}

// validateHackerTarget rejects the plain-text errors the service returns with HTTP 200.
func validateHackerTarget(body []byte) error {
	low := strings.ToLower(strings.TrimSpace(string(body)))
	if strings.HasPrefix(low, "error") || strings.Contains(low, "api count exceeded") || strings.HasPrefix(low, "<") {
		return fmt.Errorf("hackertarget: %s", strings.TrimSpace(string(body)))
	}
	return nil
}

var crtOpts = Opts{Validate: validateJSONArray, MaxBody: 256 << 20}

func parseCrt(body []byte, domain string, agg aggregator) error {
	var rows []crtRow
	if err := json.Unmarshal(body, &rows); err != nil {
		return fmt.Errorf("crt.sh returned an unusable response: %v", err)
	}
	for _, r := range rows {
		names := strings.Split(r.NameValue, "\n")
		names = append(names, r.CommonName)
		seen := map[string]bool{}
		nb, na := parseTime(r.NotBefore), parseTime(r.NotAfter)
		for _, raw := range names {
			n, ok := CleanName(raw, domain)
			if !ok || seen[n] {
				continue
			}
			seen[n] = true
			agg.add(n, nb, na, r.IssuerName, 1)
		}
	}
	return nil
}

// fetchCrtSh performs the crt.sh query with one retry on 404.
// crt.sh is known to return 404 transiently when overloaded, even for
// domains that have certificates. A single retry after a short delay
// resolves this in most cases without adding meaningful latency.
func fetchCrtSh(ctx context.Context, h *HTTP, u string) ([]byte, string, error) {
	body, id, err := h.GetOpts(ctx, "crtsh", u, crtOpts)
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) && se.Code == 404 {
			// crt.sh returns 404 when overloaded; retry once after a pause.
			select {
			case <-time.After(3 * time.Second):
			case <-ctx.Done():
				return nil, id, ctx.Err()
			}
			body2, id2, err2 := h.GetOpts(ctx, "crtsh", u, crtOpts)
			if err2 == nil {
				return body2, id2, nil
			}
			// Both attempts failed; report the second error (more recent).
			return nil, id2, fmt.Errorf("crt.sh unavailable (two attempts, last: %v); retry later or use --sources certspotter,otx", err2)
		}
		return nil, id, err
	}
	return body, id, nil
}

func (c CrtSh) Fetch(ctx context.Context, h *HTTP, domain string) ([]Found, []string, error) {
	u := baseOr(c.Base, "https://crt.sh") + "/?q=%25." + url.QueryEscape(domain) + "&output=json"
	body, id, err := fetchCrtSh(ctx, h, u)
	ids := []string{id}
	if err != nil {
		return nil, ids, err
	}
	agg := aggregator{}
	if err := parseCrt(body, domain, agg); err != nil {
		return nil, ids, err
	}
	return agg.list(), ids, nil
}

// CertHistory asks crt.sh about one exact name (used for lookalike checks).
func CertHistory(ctx context.Context, h *HTTP, base, name string) (count int, latest time.Time, evID string, err error) {
	u := baseOr(base, "https://crt.sh") + "/?q=" + url.QueryEscape(name) + "&output=json"
	body, id, err := h.GetOpts(ctx, "crtsh", u, crtOpts)
	if err != nil {
		return 0, time.Time{}, id, err
	}
	var rows []crtRow
	if err := json.Unmarshal(body, &rows); err != nil {
		return 0, time.Time{}, id, fmt.Errorf("crt.sh returned a non-JSON response")
	}
	for _, r := range rows {
		if nb := parseTime(r.NotBefore); nb.After(latest) {
			latest = nb
		}
	}
	return len(rows), latest, id, nil
}

// ---- Cert Spotter -------------------------------------------------------

type CertSpotter struct{ Base string }

func (CertSpotter) Name() string { return "certspotter" }

func (c CertSpotter) Fetch(ctx context.Context, h *HTTP, domain string) ([]Found, []string, error) {
	base := baseOr(c.Base, "https://api.certspotter.com")
	agg := aggregator{}
	var ids []string
	after := ""
	var partial *PartialError
	exhausted := true
	for page := 0; page < maxCertSpotterPages; page++ {
		u := base + "/v1/issuances?domain=" + url.QueryEscape(domain) +
			"&include_subdomains=true&expand=dns_names&expand=issuer"
		if after != "" {
			u += "&after=" + url.QueryEscape(after)
		}
		body, id, err := h.GetOpts(ctx, "certspotter", u, Opts{Validate: validateJSONArray})
		ids = append(ids, id)
		if err != nil {
			if page > 0 {
				partial = &PartialError{Reason: fmt.Sprintf("page %d failed (%v); earlier pages were kept", page+1, err)}
				exhausted = false
				break
			}
			return nil, ids, err
		}
		var rows []struct {
			ID        json.RawMessage `json:"id"`
			DNSNames  []string        `json:"dns_names"`
			NotBefore string          `json:"not_before"`
			NotAfter  string          `json:"not_after"`
			Issuer    struct {
				Name         string `json:"name"`
				FriendlyName string `json:"friendly_name"`
			} `json:"issuer"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			if page > 0 {
				partial = &PartialError{Reason: fmt.Sprintf("page %d was unreadable (%v); earlier pages were kept", page+1, err)}
				exhausted = false
				break
			}
			return nil, ids, fmt.Errorf("certspotter returned unexpected data: %v", err)
		}
		if len(rows) == 0 {
			exhausted = false
			break
		}
		for _, r := range rows {
			nb, na := parseTime(r.NotBefore), parseTime(r.NotAfter)
			iss := r.Issuer.FriendlyName
			if iss == "" {
				iss = r.Issuer.Name
			}
			seen := map[string]bool{}
			for _, raw := range r.DNSNames {
				if n, ok := CleanName(raw, domain); ok && !seen[n] {
					seen[n] = true
					agg.add(n, nb, na, iss, 1)
				}
			}
		}
		last := strings.Trim(string(rows[len(rows)-1].ID), `"`)
		if last == "" || last == after {
			exhausted = false
			break
		}
		after = last
	}
	if partial == nil && exhausted {
		partial = &PartialError{Reason: fmt.Sprintf("page limit (%d pages) reached; %d hosts discovered, additional hosts may exist", maxCertSpotterPages, len(agg))}
	}
	if partial != nil {
		return agg.list(), ids, partial
	}
	return agg.list(), ids, nil
}

// ---- AlienVault OTX passive DNS ----------------------------------------

type OTX struct{ Base string }

func (OTX) Name() string { return "otx" }

func (o OTX) Fetch(ctx context.Context, h *HTTP, domain string) ([]Found, []string, error) {
	u := baseOr(o.Base, "https://otx.alienvault.com") + "/api/v1/indicators/domain/" + url.PathEscape(domain) + "/passive_dns"
	body, id, err := h.GetOpts(ctx, "otx", u, Opts{Validate: validateJSONObject})
	ids := []string{id}
	if err != nil {
		return nil, ids, err
	}
	var resp struct {
		PassiveDNS []struct {
			Address    string `json:"address"`
			First      string `json:"first"`
			Hostname   string `json:"hostname"`
			RecordType string `json:"record_type"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, ids, fmt.Errorf("otx returned unexpected data: %v", err)
	}
	agg := aggregator{}
	for _, r := range resp.PassiveDNS {
		n, ok := CleanName(r.Hostname, domain)
		if !ok {
			continue
		}
		var ips []string
		if t := strings.ToUpper(r.RecordType); t == "A" || t == "AAAA" {
			ips = append(ips, r.Address)
		}
		agg.add(n, parseTime(r.First), time.Time{}, "", 0, ips...)
	}
	return agg.list(), ids, nil
}

// ---- HackerTarget (free tier: ~50 requests/day) --------------------------

type HackerTarget struct{ Base string }

func (HackerTarget) Name() string { return "hackertarget" }

func (s HackerTarget) Fetch(ctx context.Context, h *HTTP, domain string) ([]Found, []string, error) {
	u := baseOr(s.Base, "https://api.hackertarget.com") + "/hostsearch/?q=" + url.QueryEscape(domain)
	body, id, err := h.GetOpts(ctx, "hackertarget", u, Opts{Validate: validateHackerTarget})
	ids := []string{id}
	if err != nil {
		return nil, ids, err
	}
	text := strings.TrimSpace(string(body))
	low := strings.ToLower(text)
	if strings.HasPrefix(low, "error") || strings.Contains(low, "api count exceeded") {
		return nil, ids, fmt.Errorf("hackertarget: %s", text)
	}
	agg := aggregator{}
	for _, line := range strings.Split(text, "\n") {
		parts := strings.Split(strings.TrimSpace(line), ",")
		n, ok := CleanName(parts[0], domain)
		if !ok {
			continue
		}
		var ips []string
		if len(parts) > 1 {
			ips = append(ips, strings.TrimSpace(parts[1]))
		}
		agg.add(n, time.Time{}, time.Time{}, "", 0, ips...)
	}
	return agg.list(), ids, nil
}
