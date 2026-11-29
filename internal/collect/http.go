package collect

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

type StatusError struct {
	Code        int
	URL         string
	RateLimited bool
}

func (e *StatusError) Error() string {
	if e.RateLimited {
		return fmt.Sprintf("HTTP 429 (rate limited) from %s", e.URL)
	}
	return fmt.Sprintf("HTTP %d from %s", e.Code, e.URL)
}

// HTTP is a polite client: per-host rate limiting, retries with backoff,
// optional disk cache, and an evidence record for every request.
type HTTP struct {
	Client  *http.Client
	UA      string
	Cache   *Cache
	Log     *evidence.Log
	MinGap  time.Duration
	Retries int
	Backoff time.Duration

	// RestrictPrivate refuses resolved non-public destinations. It is enabled
	// by scan.NewClients (production) and left off by NewHTTP so that package
	// tests can talk to local httptest servers. See AllowPrivateDestinations.
	RestrictPrivate bool

	mu   sync.Mutex
	next map[string]time.Time
}

// allowPrivateDestinationsForTests relaxes the dial-time guard. It is set only
// by TestMain of packages whose tests use local servers, never by production
// code, and it does not relax the redirect check (which has its own override).
var allowPrivateDestinationsForTests bool

// AllowPrivateDestinationsForTests relaxes the private-destination guard for
// tests that talk to loopback servers. It is a no-op in a production binary:
// detecting the Go test flag set prevents any shipped caller from disabling
// the DNS-rebinding / SSRF boundary at runtime.
func AllowPrivateDestinationsForTests(on bool) {
	if flag.Lookup("test.v") == nil {
		return
	}
	allowPrivateDestinationsForTests = on
}

func NewHTTP(timeout time.Duration, ua string, gap time.Duration, cache *Cache, log *evidence.Log) *HTTP {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = timeout
	h := &HTTP{
		Client:  &http.Client{Timeout: 4 * timeout, Transport: tr, CheckRedirect: checkRedirect},
		UA:      ua,
		Cache:   cache,
		Log:     log,
		MinGap:  gap,
		Retries: 3,
		Backoff: 2 * time.Second,
		next:    map[string]time.Time{},
	}
	// Control runs with the address returned by DNS, i.e. after resolution.
	// Checking it here (and not just on the URL string) prevents DNS rebinding
	// from steering a request at loopback/private/link-local infrastructure.
	dialer := &net.Dialer{Timeout: timeout, Control: func(network, address string, _ syscall.RawConn) error {
		if !h.RestrictPrivate || allowPrivateDestinationsForTests {
			return nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("unsafe destination %q: %w", address, err)
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			return fmt.Errorf("unsafe destination %q: resolved address is not an IP", address)
		}
		if !IsPublicIP(ip) {
			return fmt.Errorf("refusing non-public destination %s", ip)
		}
		return nil
	}}
	tr.DialContext = dialer.DialContext
	return h
}

// SetGap changes the minimum delay between requests to the same host.
func (h *HTTP) SetGap(d time.Duration) {
	h.mu.Lock()
	h.MinGap = d
	h.mu.Unlock()
}

func (h *HTTP) wait(ctx context.Context, host string) error {
	h.mu.Lock()
	gap := h.MinGap
	if gap <= 0 {
		h.mu.Unlock()
		return ctx.Err()
	}
	now := time.Now()
	t := h.next[host]
	if t.Before(now) {
		t = now
	}
	h.next[host] = t.Add(gap)
	h.mu.Unlock()
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Opts tunes one request. The zero value is the normal polite behaviour.
type Opts struct {
	Headers map[string]string
	// Retries overrides the client's retry count when non-nil (0 = fail fast).
	Retries *int
	// Sensitive responses (anything that may contain secrets) are neither
	// cached on disk nor kept as raw evidence; only their SHA-256 is recorded.
	Sensitive bool
	// Validate, when set, runs on a 200 body BEFORE it is cached or returned.
	// A failure is treated like a transient error (retried, never cached), so
	// an HTML error page served with status 200 cannot poison the cache.
	Validate func([]byte) error
	// MaxBody overrides the default body cap (DefaultMaxBody). Exceeding it is
	// a *TooLargeError, never a silent truncation.
	MaxBody int64
}

// DefaultMaxBody is the per-response cap when Opts.MaxBody is zero.
const DefaultMaxBody int64 = 64 << 20

// TooLargeError reports a response that exceeded the body cap. Truncated JSON
// would parse as garbage or silently drop rows, so it is surfaced instead.
type TooLargeError struct {
	URL string
	Max int64
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("response from %s exceeds %d bytes; narrow the query or raise the cap", e.URL, e.Max)
}

// bodyError marks a failure while reading the body (after headers arrived).
// Repeating the identical request rarely helps, so GetOpts retries it once at most.
type bodyError struct{ err error }

func (e *bodyError) Error() string { return "reading response body: " + e.err.Error() }
func (e *bodyError) Unwrap() error { return e.err }

// doRA performs the request and reports the parsed Retry-After delay (0 when absent).
func (h *HTTP) doRA(ctx context.Context, rawURL string, headers map[string]string, max int64, ra *time.Duration) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", h.UA)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if ra != nil {
		*ra = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	if max <= 0 {
		max = DefaultMaxBody
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, resp.StatusCode, &bodyError{err}
	}
	if int64(len(body)) > max {
		return nil, resp.StatusCode, &TooLargeError{URL: rawURL, Max: max}
	}
	return body, resp.StatusCode, nil
}

// Get fetches rawURL and returns the body plus the evidence ID of the request.
func (h *HTTP) Get(ctx context.Context, source, rawURL string) ([]byte, string, error) {
	return h.GetOpts(ctx, source, rawURL, Opts{})
}

// GetOpts is Get with per-request options (extra headers, retries, secrecy).
func (h *HTTP) GetOpts(ctx context.Context, source, rawURL string, o Opts) ([]byte, string, error) {
	cache := h.Cache
	if o.Sensitive {
		cache = nil
	}
	retries := h.Retries
	if o.Retries != nil {
		retries = *o.Retries
	}
	if e, ok := cache.Get(rawURL); ok {
		id := h.Log.AddRaw(model.Evidence{
			Kind: "http", Source: source, Target: rawURL, FetchedAt: e.Fetched,
			Status: strconv.Itoa(e.Status), Bytes: len(e.Body), SHA256: evidence.Hash(e.Body),
			Cached: true, Note: "served from local cache",
		}, e.Body)
		return e.Body, id, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	if err := validateRequestURL(u, h.RestrictPrivate); err != nil {
		return nil, "", err
	}
	var lastErr error
	var lastID string
	bodyFails := 0
	var retryAfter time.Duration
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			wait := h.Backoff << (attempt - 1)
			wait = wait/2 + time.Duration(rand.Int63n(int64(wait/2)+1))
			if retryAfter > wait {
				wait = retryAfter
			}
			retryAfter = 0
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, lastID, ctx.Err()
			}
		}
		if err := h.wait(ctx, u.Host); err != nil {
			return nil, lastID, err
		}
		var ra time.Duration
		body, status, err := h.doRA(ctx, rawURL, o.Headers, o.MaxBody, &ra)
		ev := model.Evidence{Kind: "http", Source: source, Target: rawURL, FetchedAt: time.Now().UTC()}
		if err != nil {
			ev.Status, ev.Note = "error", err.Error()
			lastID = h.Log.Add(ev)
			lastErr = err
			if ctx.Err() != nil {
				return nil, lastID, ctx.Err()
			}
			var tl *TooLargeError
			if isNotFound(err) || isPermanent(err) || errors.As(err, &tl) {
				break
			}
			var be *bodyError
			if errors.As(err, &be) {
				bodyFails++
				if bodyFails > 1 {
					break
				}
			}
			continue
		}
		ev.Status, ev.Bytes, ev.SHA256 = strconv.Itoa(status), len(body), evidence.Hash(body)
		var verr error
		if status == http.StatusOK && o.Validate != nil {
			if verr = o.Validate(body); verr != nil {
				ev.Status, ev.Note = "invalid", "HTTP 200 but body rejected: "+verr.Error()
			}
		}
		if o.Sensitive {
			lastID = h.Log.Add(ev)
		} else {
			lastID = h.Log.AddRaw(ev, body)
		}
		switch {
		case status == http.StatusOK:
			if verr != nil {
				lastErr = verr
				continue
			}
			if cache != nil {
				cache.Put(rawURL, status, body)
			}
			return body, lastID, nil
		case status == http.StatusTooManyRequests:
			lastErr = &StatusError{Code: status, URL: rawURL, RateLimited: true}
			if ra > MaxRetryAfter {
				return nil, lastID, lastErr
			}
			retryAfter = ra
		case status >= 500:
			lastErr = &StatusError{Code: status, URL: rawURL}
			if ra > MaxRetryAfter {
				return nil, lastID, lastErr
			}
			retryAfter = ra
		default:
			return nil, lastID, &StatusError{Code: status, URL: rawURL}
		}
	}
	return nil, lastID, lastErr
}

// MaxRetryAfter is the longest server-requested pause honoured; a longer one
// ends the attempt (the source is reported as failed) instead of stalling a scan.
const MaxRetryAfter = 60 * time.Second

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// maxRedirects bounds redirect chains (RDAP referrals normally need 1-2).
const maxRedirects = 5

// validateRequestURL is the scheme/target guard for the *initial* URL. The
// redirect guard alone is not enough: a caller-supplied base could otherwise
// point the client at http://127.0.0.1 or at a non-HTTP scheme.
func validateRequestURL(u *url.URL, restrictPrivate bool) error {
	if u == nil {
		return errors.New("empty request URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("refusing unsupported URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("request URL has no host")
	}
	if restrictPrivate && !allowPrivateDestinationsForTests {
		if ip := net.ParseIP(u.Hostname()); ip != nil && !IsPublicIP(ip) {
			return fmt.Errorf("refusing non-public destination %s", ip)
		}
	}
	return nil
}

// checkRedirect keeps legitimate referrals (rdap.org -> registry) working but
// refuses downgrades to plain HTTP, long chains, and redirects whose target is
// a literal loopback/private/link-local address, so a compromised or
// malicious upstream cannot steer the tool at the local network.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("refusing redirect to unsupported scheme %q", req.URL.Scheme)
	}
	if len(via) > 0 {
		from := strings.ToLower(via[len(via)-1].URL.Scheme)
		if from == "https" && scheme != "https" {
			return fmt.Errorf("refusing redirect from https to %s", req.URL.Scheme)
		}
	}
	if ip := net.ParseIP(req.URL.Hostname()); ip != nil && !IsPublicIP(ip) && !allowPrivateRedirects {
		return fmt.Errorf("refusing redirect to non-public address %s", ip)
	}
	return nil
}

// allowPrivateRedirects is flipped only by tests that use local servers.
var allowPrivateRedirects bool

// IsPublicIP reports whether ip is a globally routable unicast address
// (IPv4-mapped IPv6 is unwrapped first).
func IsPublicIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		// Exclude special-use and documentation-only IPv4 blocks in addition
		// to the ranges covered by net.IP's broad unicast predicates.
		if v4[0] == 0 || (v4[0] == 100 && v4[1]&0xC0 == 64) ||
			(v4[0] == 192 && ((v4[1] == 0 && (v4[2] == 0 || v4[2] == 2)) || (v4[1] == 88 && v4[2] == 99))) ||
			(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19 || (v4[1] == 51 && v4[2] == 100))) ||
			(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) || v4[0] >= 240 {
			return false
		}
	} else if len(ip) == net.IPv6len {
		// RFC 3849 and RFC 9637 documentation prefixes are not globally
		// routable, although net.IP.IsGlobalUnicast reports them as unicast.
		if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8) ||
			(ip[0] == 0x3f && ip[1]&0xf0 == 0xf0) {
			return false
		}
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!ip.IsMulticast() && !ip.IsUnspecified()
}

// isPermanent reports failures where repeating the identical request cannot
// help: a refused connection, an untrusted/invalid certificate, a redirect
// we refused. Timeouts, resets and 5xx stay retryable.
func isPermanent(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	if errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) {
		return true
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "connection refused") || strings.Contains(m, "actively refused") ||
		strings.Contains(m, "refusing redirect") || strings.Contains(m, "stopped after")
}
