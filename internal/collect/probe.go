package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"osintmap/internal/textsafe"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

// probeAllowPrivate disables the destination guard; set only by tests that
// probe local servers.
var probeAllowPrivate bool

// publicOnly runs on the address actually being connected to (after DNS
// resolution), so it also stops DNS-rebinding and names that resolve to
// loopback, private, link-local or metadata addresses. Passive sources are
// untrusted: anyone can publish a certificate or DNS name that points at
// 127.0.0.1 or 169.254.169.254.
func publicOnly(network, address string, _ syscall.RawConn) error {
	if probeAllowPrivate {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !IsPublicIP(ip) {
		return fmt.Errorf("refusing to probe non-public address %s", host)
	}
	return nil
}

// Probe makes ONE request per scheme to the host's front page (no crawling,
// no redirects followed). It contacts the target, so it is opt-in (--probe).
func Probe(ctx context.Context, host string, timeout time.Duration, ua string, log *evidence.Log) (*model.WebInfo, []string) {
	var ids []string
	w, id, err := probeURL(ctx, "https://"+host+"/", host, timeout, ua, log)
	ids = append(ids, id)
	if err == nil {
		return w, ids
	}
	httpsErr := err.Error()
	w2, id2, err2 := probeURL(ctx, "http://"+host+"/", host, timeout, ua, log)
	ids = append(ids, id2)
	if err2 != nil {
		return &model.WebInfo{URL: "https://" + host + "/", HTTPSError: httpsErr, Error: err2.Error()}, ids
	}
	w2.HTTPSError = httpsErr
	return w2, ids
}

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	genRe   = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
)

func probeClient(timeout time.Duration, skipVerify bool) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: timeout, Control: publicOnly}).DialContext}
	if skipVerify {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // certificate inspection only
	}
	return &http.Client{Timeout: timeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// unverifiableTLS reports whether an error is a certificate/trust failure.
// Only in that case may a second, unverified handshake be used to inspect the
// chain; its response body is never used as evidence or scoring input.
func unverifiableTLS(err error) bool {
	var inv x509.CertificateInvalidError
	var hn x509.HostnameError
	var ua x509.UnknownAuthorityError
	var cv *tls.CertificateVerificationError
	return errors.As(err, &inv) || errors.As(err, &hn) || errors.As(err, &ua) || errors.As(err, &cv)
}

func probeURL(ctx context.Context, rawURL, host string, timeout time.Duration, ua string, log *evidence.Log) (*model.WebInfo, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", ua)
	ev := model.Evidence{Kind: "http", Source: "probe", Target: rawURL, FetchedAt: time.Now().UTC()}

	// Content is fetched only over a verified TLS channel. Previously the
	// probe used InsecureSkipVerify for the fetch and downgraded certificate
	// failures to a diagnostic string, letting an on-path attacker inject
	// forged headers, titles and technology fingerprints into evidence.
	resp, err := probeClient(timeout, false).Do(req)
	if err != nil && unverifiableTLS(err) {
		inspection, ierr := probeClient(timeout, true).Do(req)
		if ierr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(inspection.Body, 256<<10))
			_ = inspection.Body.Close()
			w := &model.WebInfo{URL: rawURL}
			if inspection.TLS != nil && len(inspection.TLS.PeerCertificates) > 0 {
				w.TLS = certInfo(inspection.TLS.PeerCertificates, host)
			}
			if w.TLS == nil {
				w.TLS = &model.CertInfo{Problem: err.Error()}
			}
			ev.Status, ev.Note = "error", "unverified TLS; body-derived observations discarded: "+err.Error()
			return w, log.Add(ev), nil
		}
	}
	if err != nil {
		ev.Status, ev.Note = "error", err.Error()
		return nil, log.Add(ev), err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))

	w := &model.WebInfo{
		URL:       rawURL,
		Status:    resp.StatusCode,
		Server:    textsafe.Line(resp.Header.Get("Server")),
		PoweredBy: textsafe.Line(resp.Header.Get("X-Powered-By")),
		Redirect:  textsafe.Line(resp.Header.Get("Location")),
	}
	text := string(body)
	if m := titleRe.FindStringSubmatch(text); m != nil {
		t := textsafe.Line(html.UnescapeString(m[1]))
		w.Title = textsafe.Truncate(t, 120)
	}
	w.Tech = DetectTech(resp.Header, text)
	w.MissingHeaders = missingHeaders(resp.Header, resp.TLS != nil)
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		w.TLS = certInfo(resp.TLS.PeerCertificates, host)
	}
	canon := fmt.Sprintf("%s|%d|%v|%s", rawURL, resp.StatusCode, resp.Header, string(body))
	ev.Status, ev.Bytes, ev.SHA256 = strconv.Itoa(resp.StatusCode), len(body), evidence.HashString(canon)
	return w, log.Add(ev), nil
}

func certInfo(chain []*x509.Certificate, host string) *model.CertInfo {
	leaf := chain[0]
	ci := &model.CertInfo{
		Subject:   leaf.Subject.CommonName,
		Issuer:    leaf.Issuer.CommonName,
		NotBefore: leaf.NotBefore.UTC(),
		NotAfter:  leaf.NotAfter.UTC(),
		SANs:      leaf.DNSNames,
	}
	if ci.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		ci.Issuer = leaf.Issuer.Organization[0]
	}
	pool := x509.NewCertPool()
	for _, c := range chain[1:] {
		pool.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool})
	if err != nil {
		var inv x509.CertificateInvalidError
		var hn x509.HostnameError
		var ua x509.UnknownAuthorityError
		switch {
		case errors.As(err, &inv) && inv.Reason == x509.Expired:
			ci.Problem = "certificate expired"
		case errors.As(err, &hn):
			ci.Problem = "certificate does not match the host name"
		case errors.As(err, &ua):
			ci.Problem = "untrusted issuer (self-signed or unknown CA)"
		default:
			ci.Problem = err.Error()
		}
	}
	return ci
}

func missingHeaders(h http.Header, isTLS bool) []string {
	var out []string
	if isTLS && h.Get("Strict-Transport-Security") == "" {
		out = append(out, "Strict-Transport-Security")
	}
	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		out = append(out, "Content-Security-Policy")
	}
	if h.Get("X-Content-Type-Options") == "" {
		out = append(out, "X-Content-Type-Options")
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		out = append(out, "X-Frame-Options")
	}
	if h.Get("Referrer-Policy") == "" {
		out = append(out, "Referrer-Policy")
	}
	return out
}

var headerTech = []struct{ Header, Contains, Name string }{
	{"Cf-Ray", "", "Cloudflare"},
	{"Server", "cloudflare", "Cloudflare"},
	{"X-Amz-Cf-Id", "", "AWS CloudFront"},
	{"X-Vercel-Id", "", "Vercel"},
	{"X-Github-Request-Id", "", "GitHub Pages"},
	{"X-Azure-Ref", "", "Azure Front Door"},
	{"X-Drupal-Cache", "", "Drupal"},
	{"X-Generator", "drupal", "Drupal"},
	{"X-Shopify-Stage", "", "Shopify"},
	{"X-Wix-Request-Id", "", "Wix"},
	{"X-Akamai-Transformed", "", "Akamai"},
	{"Server", "akamaighost", "Akamai"},
	{"X-Served-By", "cache-", "Fastly"},
	{"Via", "varnish", "Varnish"},
	{"X-Pingback", "xmlrpc.php", "WordPress"},
	{"Server", "netlify", "Netlify"},
	{"X-Nf-Request-Id", "", "Netlify"},
	{"Server", "gws", "Google Web Server"},
}

var bodyTech = []struct{ Contains, Name string }{
	{"wp-content/", "WordPress"},
	{"wp-includes/", "WordPress"},
	{"/_next/", "Next.js"},
	{"__nuxt", "Nuxt"},
	{"ng-version=", "Angular"},
	{"data-reactroot", "React"},
	{"cdn.shopify.com", "Shopify"},
	{"content=\"joomla", "Joomla"},
	{"drupal-settings-json", "Drupal"},
	{"/sites/default/files", "Drupal"},
	{"jekyll", "Jekyll"},
	{"hugo ", "Hugo"},
	{"gatsby", "Gatsby"},
	{"cdn.jsdelivr.net/npm/bootstrap", "Bootstrap"},
	{"jquery", "jQuery"},
}

var cookieTech = []struct{ Prefix, Name string }{
	{"phpsessid", "PHP"},
	{"jsessionid", "Java"},
	{"asp.net_sessionid", "ASP.NET"},
	{"laravel_session", "Laravel"},
	{"connect.sid", "Node.js (Express)"},
	{"_rails", "Ruby on Rails"},
	{"__cfduid", "Cloudflare"},
	{"awsalb", "AWS ALB"},
}

// DetectTech guesses technologies from response headers and the page body.
func DetectTech(h http.Header, body string) []string {
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" {
			seen[s] = true
		}
	}
	for _, r := range headerTech {
		v := h.Get(r.Header)
		if v == "" {
			continue
		}
		if r.Contains == "" || strings.Contains(strings.ToLower(v), r.Contains) {
			add(r.Name)
		}
	}
	if s := h.Get("Server"); s != "" {
		add("Server: " + s)
	}
	if s := h.Get("X-Powered-By"); s != "" {
		add("Powered-By: " + s)
	}
	for _, c := range h.Values("Set-Cookie") {
		lc := strings.ToLower(c)
		for _, r := range cookieTech {
			if strings.HasPrefix(lc, r.Prefix) {
				add(r.Name)
			}
		}
	}
	lb := strings.ToLower(body)
	for _, r := range bodyTech {
		if strings.Contains(lb, r.Contains) {
			add(r.Name)
		}
	}
	if m := genRe.FindStringSubmatch(body); m != nil {
		add("Generator: " + strings.TrimSpace(m[1]))
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
