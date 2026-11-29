package collect

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strings"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

// Resolver is the subset of *net.Resolver we use; tests swap in a fake.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// NewResolver returns a resolver pinned to server ("1.1.1.1" or "1.1.1.1:53")
// when given, or a pure-Go system resolver otherwise.
//
// The system resolver always uses PreferGo: true (the pure-Go implementation)
// rather than net.DefaultResolver. On Linux, net.DefaultResolver delegates to
// the C library (glibc res_query), which does NOT send EDNS0 by default and
// therefore queries with a 512-byte UDP buffer. Large TXT responses (e.g.
// Microsoft's SPF with multiple includes) get truncated, and the C library's
// TCP fallback may target a local server that does not support TCP DNS.
//
// The pure-Go resolver sends EDNS0 with a 1232-byte buffer (DNS Flag Day 2020)
// and performs its own TCP fallback, which handles large responses correctly.
func NewResolver(server string, timeout time.Duration) Resolver {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if server == "" {
		// Pure-Go system resolver: reads /etc/resolv.conf for nameservers,
		// sends EDNS0 (1232-byte buffer), and does TCP fallback internally.
		d := net.Dialer{Timeout: timeout}
		return &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return d.DialContext(ctx, network, address)
			},
		}
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	d := net.Dialer{Timeout: timeout}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, server)
		},
	}
}

// NewTCPResolver returns a resolver that talks DNS over TCP only. It is the
// last-resort retry for large answers (e.g. a big TXT set) when UDP answers
// are truncated and the normal TCP fallback fails. It returns nil when no
// server can be determined (system resolver on Windows).
func NewTCPResolver(server string, timeout time.Duration) Resolver {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if server == "" && runtime.GOOS == "windows" {
		return nil
	}
	if server != "" {
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
		}
	}
	d := net.Dialer{Timeout: timeout}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, address string) (net.Conn, error) {
			if server != "" {
				address = server
			}
			return d.DialContext(ctx, "tcp", address)
		},
	}
}

// DNS wraps a Resolver with timeouts and evidence logging.
type DNS struct {
	R       Resolver
	TCP     Resolver // optional TCP-only resolver used for the last retry
	Timeout time.Duration
	Log     *evidence.Log
	// RetryDelay is the base pause between attempts (default 300 ms).
	RetryDelay time.Duration
}

// HealthCheck probes the resolver with a known large TXT record to verify it
// can handle oversized responses. Call this before a scan to detect resolvers
// that silently truncate or drop large answers.
//
// It returns nil on success, or a descriptive error explaining the likely
// problem (truncation, TCP unavailable, timeout).
func (d *DNS) HealthCheck(ctx context.Context) error {
	// microsoft.com has a multi-line SPF TXT well over 512 bytes.
	// If our resolver can fetch it, large TXT handling works.
	c, cancel := d.tctx(ctx)
	txt, err := d.R.LookupTXT(c, "microsoft.com")
	cancel()
	if err != nil {
		return fmt.Errorf("resolver health check failed (TXT microsoft.com): %w — "+
			"the resolver may not handle large DNS responses; "+
			"try a public resolver like 1.1.1.1 or 8.8.8.8", err)
	}
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			return nil
		}
	}
	return fmt.Errorf("resolver health check: no SPF record found in TXT microsoft.com "+
		"(got %d records) — response may be truncated", len(txt))
}

// lookupTXT retries transient failures (timeouts, SERVFAIL, truncated UDP
// answers whose TCP retry failed). "Not found" is a definitive answer and is
// never retried. The last attempt uses the TCP-only resolver when available.
func (d *DNS) lookupTXT(ctx context.Context, name string) ([]string, error) {
	delay := d.RetryDelay
	if delay <= 0 {
		delay = 300 * time.Millisecond
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		r := d.R
		if attempt == 2 && d.TCP != nil {
			r = d.TCP
		}
		c, cancel := d.tctx(ctx)
		txt, err := r.LookupTXT(c, name)
		cancel()
		if err == nil || isNotFound(err) {
			return txt, err
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay * time.Duration(attempt+1)):
		}
	}
	return nil, lastErr
}

func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func (d *DNS) tctx(ctx context.Context) (context.Context, context.CancelFunc) {
	if d.Timeout <= 0 {
		return context.WithTimeout(ctx, 5*time.Second)
	}
	return context.WithTimeout(ctx, d.Timeout)
}

func uniqSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// isRecord reports whether a TXT value starts with the given version tag
// (case-insensitive) followed by end-of-string, whitespace or ";".
func isRecord(txt, tag string) bool {
	t := strings.ToLower(strings.TrimSpace(txt))
	if !strings.HasPrefix(t, tag) {
		return false
	}
	rest := t[len(tag):]
	return rest == "" || rest[0] == ' ' || rest[0] == ';' || rest[0] == '\t'
}

func trimDot(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func (d *DNS) record(target, status, canon string) string {
	return d.Log.Add(model.Evidence{
		Kind: "dns", Source: "dns", Target: target, Status: status,
		Bytes: len(canon), SHA256: evidence.HashString(canon),
	})
}

// Host resolves A/AAAA/CNAME for one name.
func (d *DNS) Host(ctx context.Context, host string) (model.DNSRecords, string) {
	rec := model.DNSRecords{Status: "ok"}
	c, cancel := d.tctx(ctx)
	ips, err := d.R.LookupHost(c, host)
	cancel()
	switch {
	case err == nil:
	case isNotFound(err):
		rec.Status = "nxdomain"
	default:
		rec.Status = "error"
	}
	for _, ip := range ips {
		if i := strings.IndexByte(ip, '%'); i >= 0 {
			ip = ip[:i]
		}
		p := net.ParseIP(ip)
		if p == nil {
			continue
		}
		if p.To4() != nil {
			rec.A = append(rec.A, p.String())
		} else {
			rec.AAAA = append(rec.AAAA, p.String())
		}
	}
	rec.A, rec.AAAA = uniqSorted(rec.A), uniqSorted(rec.AAAA)
	c2, cancel2 := d.tctx(ctx)
	cn, err2 := d.R.LookupCNAME(c2, host)
	cancel2()
	cn = trimDot(cn)
	if err2 == nil && cn != "" && cn != host {
		rec.CNAME = cn
	}
	canon := fmt.Sprintf("%s|%s|A:%s|AAAA:%s|CNAME:%s", host, rec.Status,
		strings.Join(rec.A, ","), strings.Join(rec.AAAA, ","), rec.CNAME)
	return rec, d.record(host+" A/AAAA/CNAME", rec.Status, canon)
}

// Reg is the quick registration check used for lookalike candidates.
type Reg struct {
	NS, MX, A, AAAA []string
	Errors          int
}

// Registration queries NS, MX and A/AAAA; any answer means "registered".
func (d *DNS) Registration(ctx context.Context, name string) (Reg, string) {
	var r Reg
	c, cancel := d.tctx(ctx)
	ns, err := d.R.LookupNS(c, name)
	cancel()
	if err != nil && !isNotFound(err) {
		r.Errors++
	}
	for _, n := range ns {
		r.NS = append(r.NS, trimDot(n.Host))
	}
	c, cancel = d.tctx(ctx)
	mx, err := d.R.LookupMX(c, name)
	cancel()
	if err != nil && !isNotFound(err) {
		r.Errors++
	}
	for _, m := range mx {
		r.MX = append(r.MX, fmt.Sprintf("%d %s", m.Pref, trimDot(m.Host)))
	}
	c, cancel = d.tctx(ctx)
	ips, err := d.R.LookupHost(c, name)
	cancel()
	if err != nil && !isNotFound(err) {
		r.Errors++
	}
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil {
			if p.To4() != nil {
				r.A = append(r.A, p.String())
			} else {
				r.AAAA = append(r.AAAA, p.String())
			}
		}
	}
	r.NS, r.MX, r.A, r.AAAA = uniqSorted(r.NS), uniqSorted(r.MX), uniqSorted(r.A), uniqSorted(r.AAAA)
	status := "unregistered"
	if len(r.NS)+len(r.MX)+len(r.A)+len(r.AAAA) > 0 {
		status = "registered"
	} else if r.Errors > 0 {
		status = "error"
	}
	canon := fmt.Sprintf("%s|NS:%s|MX:%s|A:%s|AAAA:%s", name, strings.Join(r.NS, ","),
		strings.Join(r.MX, ","), strings.Join(r.A, ","), strings.Join(r.AAAA, ","))
	return r, d.record(name+" NS/MX/A", status, canon)
}

// Apex collects NS, MX, TXT, SPF and DMARC for the root domain.
// LookupErrors counts real failures (timeouts, SERVFAIL); NXDOMAIN/no-data
// answers are not errors, so findings can tell "absent" from "unknown".
func (d *DNS) Apex(ctx context.Context, domain string) model.Apex {
	var ap model.Apex
	count := func(err error) bool {
		if err != nil && !isNotFound(err) {
			ap.LookupErrors++
			return true
		}
		return false
	}
	c, cancel := d.tctx(ctx)
	ns, err := d.R.LookupNS(c, domain)
	cancel()
	ap.NSFailed = count(err)
	for _, n := range ns {
		ap.NS = append(ap.NS, trimDot(n.Host))
	}
	c, cancel = d.tctx(ctx)
	mx, err := d.R.LookupMX(c, domain)
	cancel()
	ap.MXFailed = count(err)
	for _, m := range mx {
		ap.MX = append(ap.MX, fmt.Sprintf("%d %s", m.Pref, trimDot(m.Host)))
	}
	txt, err := d.lookupTXT(ctx, domain)
	ap.TXTFailed = count(err)
	// SPF is extracted from the raw answer: de-duplicating first would hide
	// "two identical v=spf1 records", which is a permerror (RFC 7208 4.5).
	for _, t := range txt {
		if isRecord(t, "v=spf1") {
			ap.SPF = append(ap.SPF, t)
		}
	}
	ap.TXT = uniqSorted(txt)
	dm, err := d.lookupTXT(ctx, "_dmarc."+domain)
	ap.DMARCFailed = count(err)
	for _, t := range dm {
		if isRecord(t, "v=dmarc1") {
			if ap.DMARC == "" {
				ap.DMARC = t
			}
			ap.DMARCRecords++
		}
	}
	ap.NS, ap.MX = uniqSorted(ap.NS), uniqSorted(ap.MX)
	ap.Services = ServicesFrom(ap.TXT, ap.MX)
	status := "ok"
	if ap.LookupErrors > 0 {
		status = "error"
	}
	canon := fmt.Sprintf("%s|NS:%s|MX:%s|TXT:%s|DMARC:%s", domain, strings.Join(ap.NS, ","),
		strings.Join(ap.MX, ","), strings.Join(ap.TXT, "\n"), ap.DMARC)
	ap.Evidence = append(ap.Evidence, d.record(domain+" NS/MX/TXT/DMARC", status, canon))
	return ap
}

// wildcardProbes is how many random labels are resolved. A wildcard answered
// from a rotating pool (CDN, round-robin) returns different addresses per
// query; the union of several probes covers far more of the pool than one.
const wildcardProbes = 4

// Wildcard tests whether random names under domain resolve (wildcard DNS).
// It returns the union of addresses seen and the first probe's evidence ID
// (every probe is also recorded in the evidence log by Host).
// failed is true when a probe hit a real DNS failure (timeout, SERVFAIL): the
// wildcard state is then UNKNOWN, not "no wildcard".
func (d *DNS) Wildcard(ctx context.Context, domain string) (ips []string, firstID string, failed bool) {
	var all []string
	for i := 0; i < wildcardProbes; i++ {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		rec, id := d.Host(ctx, "osintmap-"+hex.EncodeToString(b)+"."+domain)
		if i == 0 {
			firstID = id
		}
		if rec.Status == "error" {
			failed = true
		}
		got := rec.IPs()
		if len(got) == 0 && i == 0 {
			return nil, id, failed // first probe NXDOMAIN: no wildcard, stop early (common case)
		}
		all = append(all, got...)
	}
	return uniqSorted(all), firstID, failed
}
