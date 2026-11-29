// Package leaks correlates a domain, its hosts and its e-mail addresses with
// public exposure data (infostealer logs, combo lists, breach corpora).
//
// Providers are pluggable. Every provider is rate limited, its sanitised
// result is cached on disk, and a provider that fails or is rate limited
// never stops the others: the failure is recorded and the scan goes on.
//
// Privacy rule: passwords and other secrets that some APIs return are dropped
// in the provider that receives them. Nothing in this package ever stores or
// prints them; only "this address / domain is exposed" is kept.
package leaks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"osintmap/internal/fsutil"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"osintmap/internal/collect"
	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

// Target is what to look for.
type Target struct {
	Domain string
	Hosts  []string // discovered sub-domains (apex included)
	Emails []string // addresses already known for the domain
}

// Result is what one provider found.
type Result struct {
	Matches  []model.LeakMatch
	Emails   []string // additional addresses the provider revealed
	Evidence []string
}

// Provider is one pluggable exposure source.
type Provider interface {
	Name() string
	Query(ctx context.Context, t Target) (Result, error)
}

// ErrRateLimited marks a provider answer that means "try later".
var ErrRateLimited = errors.New("rate limited")

// ErrSkipped marks a provider that is not configured (e.g. missing API key).
var ErrSkipped = errors.New("not configured")

// Runner executes providers politely and records the outcome.
type Runner struct {
	Providers []Provider
	CacheDir  string        // "" disables the result cache
	CacheTTL  time.Duration // 0 disables the result cache
	Gap       time.Duration // minimum delay between two providers' requests
	Timeout   time.Duration // per provider (default 30s)
	Evidence  *evidence.Log
	Now       func() time.Time
}

type cached struct {
	At     time.Time `json:"at"`
	Result Result    `json:"result"`
}

func (r *Runner) cachePath(p Provider, t Target) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s", p.Name(), t.Domain, strings.Join(sorted(t.Emails), ","))
	return filepath.Join(r.CacheDir, "leaks_"+p.Name()+"_"+hex.EncodeToString(h.Sum(nil))[:24]+".json")
}

func (r *Runner) readCache(p Provider, t Target, now time.Time) (Result, bool) {
	if r.CacheDir == "" || r.CacheTTL <= 0 {
		return Result{}, false
	}
	b, err := os.ReadFile(r.cachePath(p, t))
	if err != nil {
		return Result{}, false
	}
	var c cached
	if json.Unmarshal(b, &c) != nil || now.Sub(c.At) > r.CacheTTL || now.Before(c.At) {
		return Result{}, false
	}
	return c.Result, true
}

func (r *Runner) writeCache(p Provider, t Target, now time.Time, res Result) {
	if r.CacheDir == "" || r.CacheTTL <= 0 {
		return
	}
	if os.MkdirAll(r.CacheDir, fsutil.DirMode) != nil {
		return
	}
	b, _ := json.Marshal(cached{At: now, Result: res})
	tmp := r.cachePath(p, t) + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		if os.Rename(tmp, r.cachePath(p, t)) != nil {
			_ = os.Remove(tmp)
		}
	}
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// Run queries every provider sequentially (they hit different free APIs and
// are rate limited), then correlates and de-duplicates the matches.
func (r *Runner) Run(ctx context.Context, t Target) *model.LeakReport {
	now := r.Now
	if now == nil {
		now = time.Now
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	rep := &model.LeakReport{CheckedAt: now().UTC()}
	emails := map[string]bool{}
	for _, e := range t.Emails {
		emails[strings.ToLower(e)] = true
	}
	var all []model.LeakMatch
	for i, p := range r.Providers {
		pr := model.LeakProviderResult{Name: p.Name()}
		if ctx.Err() != nil {
			pr.Status, pr.Error = "error", ctx.Err().Error()
			rep.Providers = append(rep.Providers, pr)
			continue
		}
		var res Result
		if c, ok := r.readCache(p, t, now()); ok {
			res = c
			pr.Cached = true
			if r.Evidence != nil {
				b, _ := json.Marshal(c)
				id := r.Evidence.Add(model.Evidence{Kind: "leaks", Source: p.Name(), Target: t.Domain, Status: "cache",
					Bytes: len(b), SHA256: evidence.Hash(b), Cached: true, Note: "sanitised result served from local cache"})
				res.Evidence = []string{id}
			}
		} else {
			if i > 0 && r.Gap > 0 {
				select {
				case <-time.After(r.Gap):
				case <-ctx.Done():
				}
			}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			var err error
			res, err = p.Query(cctx, t)
			cancel()
			switch {
			case err == nil:
				r.writeCache(p, t, now(), res)
			case errors.Is(err, ErrSkipped):
				pr.Status, pr.Error = "skipped", err.Error()
			case errors.Is(err, ErrRateLimited) || isStatus(err, 429):
				pr.Status, pr.Error = "rate-limited", "provider rate limit reached; result skipped, try again later"
			default:
				pr.Status, pr.Error = "error", err.Error()
			}
			if err != nil {
				pr.Evidence = res.Evidence
				rep.Providers = append(rep.Providers, pr)
				continue
			}
		}
		pr.Status = "ok"
		pr.Matches = len(res.Matches)
		pr.Evidence = res.Evidence
		for _, e := range res.Emails {
			emails[strings.ToLower(e)] = true
		}
		for _, m := range res.Matches {
			m.Provider = p.Name()
			if len(m.Evidence) == 0 {
				m.Evidence = res.Evidence
			}
			all = append(all, m)
		}
		rep.Providers = append(rep.Providers, pr)
	}
	rep.Matches = Correlate(t, all)
	// every match gets its own evidence record (source, time, SHA-256 of the
	// canonical match), so evidence.json lists all matches individually
	if r.Evidence != nil {
		for i := range rep.Matches {
			m := &rep.Matches[i]
			b, _ := json.Marshal(struct{ P, K, S, T string }{m.Provider, m.Kind, strings.ToLower(m.Subject), m.Title})
			id := r.Evidence.Add(model.Evidence{Kind: "leak-match", Source: m.Provider, Target: MaskEmail(m.Subject), Status: "match",
				Bytes: len(b), SHA256: evidence.Hash(b), Note: m.Title})
			m.Evidence = append(append([]string(nil), m.Evidence...), id)
		}
	}
	for e := range emails {
		rep.Emails = append(rep.Emails, e)
	}
	sort.Strings(rep.Emails)
	return rep
}

func isStatus(err error, code int) bool {
	var se *collect.StatusError
	return errors.As(err, &se) && se.Code == code
}

// Correlate attaches every match to the asset it belongs to and removes
// duplicates. An address user@mail.example.com belongs to the host
// mail.example.com when that host was discovered, otherwise to the apex.
func Correlate(t Target, in []model.LeakMatch) []model.LeakMatch {
	hosts := map[string]bool{}
	for _, h := range t.Hosts {
		hosts[strings.ToLower(h)] = true
	}
	seen := map[string]bool{}
	var out []model.LeakMatch
	for _, m := range in {
		if m.Asset == "" || m.Asset == t.Domain {
			m.Asset = t.Domain
			if i := strings.LastIndexByte(m.Subject, '@'); i >= 0 {
				if h := strings.ToLower(m.Subject[i+1:]); hosts[h] {
					m.Asset = h
				}
			} else if hosts[strings.ToLower(m.Subject)] {
				m.Asset = strings.ToLower(m.Subject)
			}
		}
		if m.Severity == "" {
			m.Severity = model.SevMedium
		}
		key := m.Provider + "|" + m.Kind + "|" + strings.ToLower(m.Subject) + "|" + m.Title
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := model.SevRank(a.Severity), model.SevRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Asset != b.Asset {
			return a.Asset < b.Asset
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.Provider < b.Provider
	})
	return out
}

// Summary counts matches per severity.
func Summary(rep *model.LeakReport) (high, medium, low int) {
	if rep == nil {
		return
	}
	for _, m := range rep.Matches {
		switch m.Severity {
		case model.SevHigh:
			high++
		case model.SevMedium:
			medium++
		default:
			low++
		}
	}
	return
}

// Findings turns matches into scan findings (category "leaks").
func Findings(rep *model.LeakReport) []model.Finding {
	if rep == nil {
		return nil
	}
	var out []model.Finding
	for _, m := range rep.Matches {
		detail := m.Detail
		if m.Count > 0 {
			detail = strings.TrimSpace(fmt.Sprintf("%d record(s). %s", m.Count, detail))
		}
		out = append(out, model.Finding{
			Severity: m.Severity, Category: "leaks", Asset: m.Asset,
			Title:  m.Title,
			Detail: fmt.Sprintf("Source: %s. %s", m.Provider, detail),
			Recommendation: "Reset the affected credentials, enforce MFA, and review whether the exposed accounts " +
				"were used for access to company systems.",
			Evidence: m.Evidence,
		})
	}
	return out
}

// BuildTarget collects the hosts and e-mail addresses already known from a snapshot.
func BuildTarget(s *model.Snapshot, extraEmails []string) Target {
	t := Target{Domain: s.Domain}
	for _, a := range s.Assets {
		t.Hosts = append(t.Hosts, a.Name)
	}
	emails := map[string]bool{}
	for _, e := range extraEmails {
		emails[strings.ToLower(strings.TrimSpace(e))] = true
	}
	// DMARC report addresses are real mailboxes of the organisation
	for _, part := range strings.Split(s.Apex.DMARC, ";") {
		part = strings.TrimSpace(part)
		for _, tag := range []string{"rua=", "ruf="} {
			if strings.HasPrefix(part, tag) {
				for _, uri := range strings.Split(part[len(tag):], ",") {
					uri = strings.TrimPrefix(strings.TrimSpace(uri), "mailto:")
					if i := strings.IndexByte(uri, '!'); i >= 0 {
						uri = uri[:i]
					}
					if strings.Count(uri, "@") == 1 && strings.HasSuffix(strings.ToLower(uri), "@"+s.Domain) {
						emails[strings.ToLower(uri)] = true
					}
				}
			}
		}
	}
	for e := range emails {
		if validEmail(e) {
			t.Emails = append(t.Emails, e)
		}
	}
	sort.Strings(t.Emails)
	return t
}

func validEmail(e string) bool {
	i := strings.IndexByte(e, '@')
	return i > 0 && i < len(e)-3 && !strings.ContainsAny(e, " \t\r\n<>,;:\"'()[]\\") && strings.Count(e, "@") == 1
}

// inDomain reports whether host is domain or one of its sub-domains.
func inDomain(host, domain string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// MaskEmail turns "alice@example.com" into "a***@example.com" for places where
// a full staff mailbox would be needlessly exposed (reports, evidence lists).
func MaskEmail(e string) string {
	i := strings.LastIndexByte(e, '@')
	if i <= 0 {
		return e
	}
	first, _ := utf8.DecodeRuneInString(e) // rune-safe for non-ASCII mailboxes
	return string(first) + "***" + e[i:]
}
