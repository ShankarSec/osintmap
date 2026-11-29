package scan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/analyze"
	"osintmap/internal/collect"
	"osintmap/internal/config"
	"osintmap/internal/diff"
	"osintmap/internal/leaks"
	"osintmap/internal/logger"
	"osintmap/internal/model"
	"osintmap/internal/report"
	"osintmap/internal/score"
)

// phaseRes is a scriptable fake DNS: phase 2 differs from phase 1.
type phaseRes struct{ phase int }

func (p phaseRes) LookupHost(_ context.Context, h string) ([]string, error) {
	m := map[string][]string{
		"example.com": {"203.0.113.10"}, "www.example.com": {"203.0.113.10"}, "mail.example.com": {"203.0.113.25"},
		"api.example.com": {"203.0.113.40"}, "dev-portal.example.com": {"198.51.100.7"}, "vpn.example.com": {"198.51.100.20"},
		"blog.example.com": {"185.199.108.153"},
		"exmple.com":       {"192.0.2.66"}, "examp1e.com": {"192.0.2.67"}, "example.net": {"203.0.113.10"},
	}
	if p.phase == 2 {
		m["api.example.com"] = []string{"203.0.113.40", "203.0.113.41"}
		m["staging.example.com"] = []string{"198.51.100.99"}
		m["exampl3.com"] = []string{"192.0.2.70"}
	}
	if v, ok := m[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: h}
}
func (p phaseRes) LookupCNAME(_ context.Context, h string) (string, error) {
	switch {
	case h == "shop.example.com" && p.phase == 1:
		return "old-shop.herokuapp.com.", nil
	case h == "blog.example.com":
		return "example-blog.github.io.", nil
	}
	return h + ".", nil
}
func (p phaseRes) LookupMX(_ context.Context, h string) ([]*net.MX, error) {
	switch {
	case h == "example.com":
		return []*net.MX{{Host: "aspmx.l.google.com.", Pref: 1}}, nil
	case h == "exmple.com":
		return []*net.MX{{Host: "mx.parked-mail.test.", Pref: 10}}, nil
	case h == "exampl3.com" && p.phase == 2:
		return []*net.MX{{Host: "mx.parked-mail.test.", Pref: 10}}, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: h}
}
func (p phaseRes) LookupNS(_ context.Context, h string) ([]*net.NS, error) {
	switch h {
	case "example.com", "example.net":
		return []*net.NS{{Host: "ns1.dns-example.net."}, {Host: "ns2.dns-example.net."}}, nil
	case "exmple.com", "examp1e.com", "exampl3.com":
		return []*net.NS{{Host: "ns.cheap-registrar.test."}}, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: h}
}
func (p phaseRes) LookupTXT(_ context.Context, h string) ([]string, error) {
	switch h {
	case "example.com":
		return []string{"v=spf1 include:_spf.google.com ~all", "google-site-verification=abc123", "atlassian-domain-verification=xyz"}, nil
	case "_dmarc.example.com":
		if p.phase == 1 {
			return []string{"v=DMARC1; p=none; rua=mailto:dmarc@example.com"}, nil
		}
		return []string{"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"}, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: h}
}

// TestGenerateSample writes a demo report (fictional data) when
// OSINTMAP_SAMPLE_DIR is set. Used to produce examples/sample-report.
func TestGenerateSample(t *testing.T) {
	out := os.Getenv("OSINTMAP_SAMPLE_DIR")
	if out == "" {
		t.Skip("set OSINTMAP_SAMPLE_DIR to generate the sample report")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/json/v2/osint-tools") {
			fmt.Fprint(w, `{"total":14,"employees":2,"users":11,"third_parties":1}`)
			return
		}
		if r.URL.Path == "/comb" {
			fmt.Fprint(w, `{"count":2,"lines":["j.doe@example.com:redacted-test-pw","m.smith@mail.example.com:redacted-test-pw"]}`)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/rdap/") {
			fmt.Fprint(w, `{"status":["client transfer prohibited"],"events":[{"eventAction":"registration","eventDate":"2012-04-17T09:00:00Z"},{"eventAction":"expiration","eventDate":"2026-11-20T09:00:00Z"},{"eventAction":"last changed","eventDate":"2026-03-01T09:00:00Z"}],"nameservers":[{"ldhName":"ns1.dns-example.net"},{"ldhName":"ns2.dns-example.net"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar, Inc."]]]}]}`)
			return
		}
		if strings.Contains(r.URL.RawQuery, "q=exmple.com") || strings.Contains(r.URL.RawQuery, "q=exampl3.com") {
			fmt.Fprintf(w, `[{"not_before":"%s","not_after":"2027-02-01T00:00:00"}]`, time.Now().UTC().Add(-72*time.Hour).Format("2006-01-02T15:04:05"))
			return
		}
		if strings.Contains(r.URL.RawQuery, "q=examp1e.com") {
			fmt.Fprint(w, `[{"not_before":"2024-01-10T00:00:00","not_after":"2024-04-10T00:00:00"}]`)
			return
		}
		fmt.Fprint(w, `[
{"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"www.example.com","name_value":"example.com\nwww.example.com","not_before":"2026-09-15T00:00:00","not_after":"2026-12-14T00:00:00"},
{"issuer_name":"C=US, O=Let's Encrypt, CN=R10","common_name":"api.example.com","name_value":"api.example.com","not_before":"2026-08-01T00:00:00","not_after":"2026-10-30T00:00:00"},
{"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"x","name_value":"dev-portal.example.com\nvpn.example.com\nmail.example.com\nblog.example.com\nshop.example.com","not_before":"2026-10-01T00:00:00","not_after":"2026-12-30T00:00:00"},
{"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"staging.example.com","name_value":"staging.example.com","not_before":"2026-10-28T00:00:00","not_after":"2027-01-26T00:00:00"}]`)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.RateLimitMs = 0
	cfg.CacheTTLMin = 0
	var prevSnap *model.Snapshot
	var prevLook *model.LookalikeScan
	for phase := 1; phase <= 2; phase++ {
		start := time.Date(2026, 11, 1+phase-1, 9, 30, 0, 0, time.UTC)
		env := Env{Cfg: cfg, Log: logger.NewWriter(logger.Quiet, nil, nil), Resolver: phaseRes{phase: phase},
			Sources: []collect.Source{collect.CrtSh{Base: srv.URL}}, RDAPBase: srv.URL + "/rdap", CrtBase: srv.URL,
			Now: func() time.Time { return start }, LeakBase: leaks.BaseURLs{HudsonRock: srv.URL, ProxyNova: srv.URL}}
		cfg.LeakProviders = []string{"hudsonrock", "proxynova"}
		env.Cfg = cfg
		res, err := Run(context.Background(), env, Options{Domain: "example.com", Sources: []string{"crtsh"}, Lookalikes: true, LookalikeMax: 600, LookalikeCerts: true, Leaks: true})
		if err != nil {
			t.Fatal(err)
		}
		snap := res.Snapshot
		// pretend --probe was used on two hosts, then recompute findings
		for i := range snap.Assets {
			a := &snap.Assets[i]
			switch a.Name {
			case "www.example.com":
				a.Web = &model.WebInfo{URL: "https://www.example.com/", Status: 200, Server: "nginx/1.24.0", Title: "Example Inc. - Home",
					Tech: []string{"Cloudflare", "Server: nginx/1.24.0", "WordPress"}, MissingHeaders: []string{"Content-Security-Policy", "Referrer-Policy"},
					TLS: &model.CertInfo{Issuer: "R11", NotBefore: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}}
			case "dev-portal.example.com":
				a.Web = &model.WebInfo{URL: "https://dev-portal.example.com/", Status: 401, Title: "Sign in", Tech: []string{"Server: Apache/2.4.57"}, Server: "Apache/2.4.57",
					MissingHeaders: []string{"Strict-Transport-Security", "X-Frame-Options"},
					TLS:            &model.CertInfo{Issuer: "R11", NotBefore: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)}}
			}
		}
		snap.Findings = analyze.Findings(snap, start)
		snap.Risk = score.Compute(snap)
		d := diff.Scan(prevSnap, snap)
		data := &report.Data{Tool: ToolName(), Domain: "example.com", Kind: "scan", Generated: start, Snapshot: snap, Diff: d,
			Lookalike: snap.Lookalikes, LookalikeDiff: diff.Lookalike(prevLook, snap.Lookalikes)}
		if prevSnap != nil {
			data.PrevID = "20261101T093000Z"
		}
		if phase == 2 {
			dir := out
			if !filepath.IsAbs(dir) {
				os.Chdir("../..") // relative paths are relative to the repository root
			}
			os.MkdirAll(dir, 0o755)
			if _, err := report.Write(dir, data, []string{"txt", "html", "pdf"}, nil); err != nil {
				t.Fatal(err)
			}
		}
		prevSnap, prevLook = snap, snap.Lookalikes
	}
}
