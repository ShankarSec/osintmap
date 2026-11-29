// Package analyze turns collected data into plain-language findings.
package analyze

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/leaks"
	"osintmap/internal/model"
)

var sensitiveWords = map[string]bool{
	"admin": true, "dev": true, "staging": true, "stage": true, "test": true, "qa": true, "uat": true,
	"internal": true, "intranet": true, "vpn": true, "jenkins": true, "gitlab": true, "git": true,
	"jira": true, "confluence": true, "grafana": true, "kibana": true, "prometheus": true,
	"sentry": true, "phpmyadmin": true, "db": true, "mysql": true, "postgres": true, "redis": true,
	"mongo": true, "backup": true, "old": true, "beta": true, "sandbox": true, "demo": true,
	"sso": true, "ldap": true, "rdp": true, "ssh": true, "ftp": true, "console": true, "debug": true,
	"preprod": true, "nexus": true, "artifactory": true, "elastic": true, "panel": true,
}

type builder struct {
	out []model.Finding
}

func (b *builder) add(sev, cat, asset, title, detail, rec string, ev []string) {
	b.out = append(b.out, model.Finding{
		Severity: sev, Category: cat, Asset: asset, Title: title,
		Detail: detail, Recommendation: rec, Evidence: ev,
	})
}

func days(d time.Duration) int { return int(d.Hours() / 24) }

// Findings derives findings from a finished snapshot. now is injectable for tests.
func Findings(s *model.Snapshot, now time.Time) []model.Finding {
	b := &builder{}
	apexFindings(b, s, now)
	for i := range s.Assets {
		assetFindings(b, &s.Assets[i], s.Domain, now)
	}
	b.out = append(b.out, leaks.Findings(s.Leaks)...)
	sort.SliceStable(b.out, func(i, j int) bool {
		ri, rj := model.SevRank(b.out[i].Severity), model.SevRank(b.out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if b.out[i].Asset != b.out[j].Asset {
			return b.out[i].Asset < b.out[j].Asset
		}
		return b.out[i].Title < b.out[j].Title
	})
	for i := range b.out {
		b.out[i].ID = fmt.Sprintf("F%03d", i+1)
		b.out[i].Confidence = ConfidenceFor(b.out[i])
	}
	return b.out
}

func apexFindings(b *builder, s *model.Snapshot, now time.Time) {
	ap, d := s.Apex, s.Domain
	hasMail := false
	for _, m := range ap.MX {
		if f := strings.Fields(m); len(f) >= 2 && !(f[0] == "0" && f[1] == ".") {
			hasMail = true
		}
	}
	resolves := len(ap.NS)+len(ap.MX)+len(ap.TXT) > 0
	for _, a := range s.Assets {
		if a.Name == d && a.Alive {
			resolves = true
		}
	}
	if ap.LookupErrors > 0 && !resolves {
		b.add(model.SevInfo, "dns", d, "Root-domain DNS lookups failed",
			"DNS queries for the root domain returned errors (timeouts or server failures), so e-mail and name-server checks were skipped rather than guessed.",
			"Check your connection or set dns_server in the config, then scan again.", ap.Evidence)
		return
	}
	if !resolves {
		b.add(model.SevInfo, "dns", d, "Root domain has no DNS data",
			"No name servers, mail servers, TXT records or addresses were found. The domain may not exist or may be mistyped; e-mail and name-server checks were skipped.",
			"Check the spelling of the domain.", ap.Evidence)
		return
	}

	emailAuthFindings(b, ap, d, hasMail)

	if len(ap.NS) == 1 {
		b.add(model.SevLow, "dns", d, "Only one name server",
			"A single name server is a single point of failure.", "Use at least two name servers on separate networks.", ap.Evidence)
	}
	if ap.Wildcard {
		b.add(model.SevInfo, "dns", d, "Wildcard DNS is enabled",
			"Random sub-domains resolve ("+strings.Join(ap.WildcardIPs, ", ")+"). Hosts pointing there may not be real services.", "", ap.Evidence)
	}

	if ap.WildcardUnknown {
		b.add(model.SevInfo, "dns", d, "Wildcard DNS could not be tested",
			"A wildcard probe failed with a DNS error (timeout or server failure), so the absence of wildcard DNS is not confirmed and some listed hosts may be wildcard artefacts.",
			"Scan again or set dns_server in the config.", ap.Evidence)
	}

	// ---- registration
	if ap.RDAP == nil && ap.RDAPError != "" {
		b.add(model.SevInfo, "registration", d, "Registration data (RDAP) unavailable",
			"The RDAP lookup failed, so expiry and registration-date checks were not performed: "+shorten(ap.RDAPError, 160),
			"Scan again later; registration findings are absent, not clean.", ap.Evidence)
	}
	if r := ap.RDAP; r != nil {
		if r.Expires != nil {
			left := r.Expires.Sub(now)
			switch {
			case left < 0:
				b.add(model.SevHigh, "registration", d, "Domain registration has expired",
					"RDAP reports an expiry date of "+r.Expires.Format("2006-01-02")+".", "Renew immediately or the domain can be taken over.", nil)
			case left < 7*24*time.Hour:
				b.add(model.SevHigh, "registration", d, "Domain expires in under 7 days",
					"Expiry date: "+r.Expires.Format("2006-01-02")+".", "Renew now and enable auto-renew.", nil)
			case left < 30*24*time.Hour:
				b.add(model.SevMedium, "registration", d, "Domain expires in under 30 days",
					fmt.Sprintf("%d days left (expiry date %s).", days(left), r.Expires.Format("2006-01-02")), "Renew and enable auto-renew.", nil)
			}
		}
		if r.Created != nil && now.Sub(*r.Created) < 30*24*time.Hour {
			b.add(model.SevInfo, "registration", d, "Domain was registered in the last 30 days",
				"Created "+r.Created.Format("2006-01-02")+". New domains deserve extra scrutiny.", "", nil)
		}
	}
}

func assetFindings(b *builder, a *model.Asset, domain string, now time.Time) {
	// dangling CNAME / takeover candidates
	if a.DNS.CNAME != "" && len(a.DNS.IPs()) == 0 && a.DNS.Status == "nxdomain" {
		prov, sig, known := collect.ProviderSignal(a.DNS.CNAME)
		switch {
		// --- SignalNX: deleted = claimable (App Service, Beanstalk, etc.)
		case known && sig == collect.SignalNX && a.DNS.CNAMEStatus == "exists":
			// The target exists (NODATA): not dangling.
		case known && sig == collect.SignalNX && a.DNS.CNAMEStatus == "nxdomain":
			b.add(model.SevHigh, "takeover", a.Name, "Possible subdomain takeover ("+prov+")",
				fmt.Sprintf("%s is a CNAME to %s, which a second resolver confirms does not exist (NXDOMAIN). %s names can be re-registered, so if the resource was deleted an attacker may be able to claim it and serve content on your domain.",
					a.Name, a.DNS.CNAME, prov),
				"Remove the DNS record, or re-create the resource at the provider.", a.Evidence)
		case known && sig == collect.SignalNX:
			b.add(model.SevMedium, "takeover", a.Name, "Possible subdomain takeover, unconfirmed ("+prov+")",
				fmt.Sprintf("%s is a CNAME to %s, which did not resolve, but the result could not be confirmed with a second resolver (offline, disabled or inconclusive). A missing-data answer can look like NXDOMAIN.", a.Name, a.DNS.CNAME),
				"Re-run with DoH confirmation enabled, or check the CNAME target manually.", a.Evidence)

		// --- SignalNXAmbiguous: NXDOMAIN ≠ claimable (Traffic Manager, etc.)
		case known && sig == collect.SignalNXAmbiguous && a.DNS.CNAMEStatus == "exists":
			// Target exists (NODATA): not dangling.
		case known && sig == collect.SignalNXAmbiguous && a.DNS.CNAMEStatus == "nxdomain":
			b.add(model.SevMedium, "takeover", a.Name, "Possible subdomain takeover, unconfirmed ("+prov+")",
				fmt.Sprintf("%s is a CNAME to %s, which a second resolver confirms does not exist (NXDOMAIN). However, %s profiles return NXDOMAIN when disabled or empty (zero endpoints) even though they are still owned and not claimable by a third party. Claimability cannot be confirmed without provider API access.",
					a.Name, a.DNS.CNAME, prov),
				"Verify via the provider console or API whether the resource still exists. If it is truly deleted, remove the CNAME record.", a.Evidence)
		case known && sig == collect.SignalNXAmbiguous:
			b.add(model.SevLow, "takeover", a.Name, "Dangling CNAME, unconfirmed ("+prov+")",
				fmt.Sprintf("%s is a CNAME to %s, which did not resolve, but the result could not be confirmed. %s profiles may return NXDOMAIN when disabled; claimability is unconfirmed.", a.Name, a.DNS.CNAME, prov),
				"Check the CNAME target manually in the provider console.", a.Evidence)

		// --- SignalHTTP: target keeps resolving; needs HTTP fingerprint
		case known && sig == collect.SignalHTTP:
			b.add(model.SevLow, "takeover", a.Name, "Dangling CNAME ("+prov+")",
				fmt.Sprintf("%s points to %s, which does not resolve. %s targets normally keep resolving, so claimability cannot be judged from DNS alone; it needs an HTTP check of the target.", a.Name, a.DNS.CNAME, prov),
				"Remove the stale DNS record.", a.Evidence)
		default:
			b.add(model.SevLow, "takeover", a.Name, "Dangling CNAME",
				fmt.Sprintf("%s points to %s, which does not resolve.", a.Name, a.DNS.CNAME),
				"Remove the stale DNS record.", a.Evidence)
		}
	}

	// sensitive-sounding live hosts
	if a.Alive && a.Type != "apex" {
		label := strings.TrimSuffix(a.Name, "."+domain)
		for _, tok := range strings.FieldsFunc(label, func(r rune) bool { return r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9') }) {
			if sensitiveWords[tok] {
				b.add(model.SevLow, "exposure", a.Name, "Sensitive-sounding host is publicly resolvable",
					fmt.Sprintf("The name contains %q, which often indicates an internal, test or admin system.", tok),
					"Confirm it must be public; restrict it behind VPN/SSO if not.", a.Evidence)
				break
			}
		}
	}

	// probe-derived findings
	w := a.Web
	if w == nil {
		return
	}
	if w.TLS != nil {
		left := w.TLS.NotAfter.Sub(now)
		switch {
		case w.TLS.Problem != "":
			b.add(model.SevMedium, "tls", a.Name, "TLS certificate problem: "+w.TLS.Problem,
				fmt.Sprintf("Issuer %q, valid until %s.", w.TLS.Issuer, w.TLS.NotAfter.Format("2006-01-02")),
				"Install a valid certificate for this host name.", a.Evidence)
		case left < 0:
			// An already-expired certificate is a higher-severity finding than
			// one nearing expiry, and "0 days left" would be misleading.
			b.add(model.SevHigh, "tls", a.Name, "TLS certificate has expired",
				fmt.Sprintf("Expired %d day(s) ago (was valid until %s, issuer %q).", maxInt(days(-left), 0), w.TLS.NotAfter.Format("2006-01-02"), w.TLS.Issuer),
				"Renew the certificate immediately and fix auto-renewal.", a.Evidence)
		case left < 14*24*time.Hour:
			b.add(model.SevMedium, "tls", a.Name, "TLS certificate expires in under 14 days",
				fmt.Sprintf("%d days left (valid until %s).", maxInt(days(left), 0), w.TLS.NotAfter.Format("2006-01-02")), "Renew the certificate or fix auto-renewal.", a.Evidence)
		case left < 30*24*time.Hour:
			b.add(model.SevLow, "tls", a.Name, "TLS certificate expires in under 30 days",
				fmt.Sprintf("%d days left (valid until %s).", days(left), w.TLS.NotAfter.Format("2006-01-02")), "Check that renewal is automated.", a.Evidence)
		}
	}
	if w.HTTPSError != "" && w.Error == "" && strings.HasPrefix(w.URL, "http://") {
		b.add(model.SevLow, "tls", a.Name, "Serves HTTP without HTTPS",
			"HTTPS did not work ("+shorten(w.HTTPSError, 100)+") but plain HTTP did.", "Enable HTTPS and redirect HTTP to it.", a.Evidence)
	}
	if len(w.MissingHeaders) > 0 && w.Error == "" {
		b.add(model.SevLow, "headers", a.Name, "Missing security headers",
			"Not set: "+strings.Join(w.MissingHeaders, ", ")+".", "Add the missing headers at the web server or CDN.", a.Evidence)
	}
	if hasVersion(w.Server) {
		b.add(model.SevInfo, "exposure", a.Name, "Server banner discloses a version",
			fmt.Sprintf("Server header: %q.", w.Server), "Hide version numbers from the Server header.", a.Evidence)
	}
}

func hasVersion(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
