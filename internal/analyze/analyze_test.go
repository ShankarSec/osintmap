package analyze

import (
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
)

func has(fs []model.Finding, sev, titlePart string) bool {
	for _, f := range fs {
		if f.Severity == sev && strings.Contains(f.Title, titlePart) {
			return true
		}
	}
	return false
}

func TestFindings(t *testing.T) {
	now := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	exp := now.Add(5 * 24 * time.Hour)
	tlsExp := now.Add(10 * 24 * time.Hour)
	s := &model.Snapshot{
		Domain: "example.com",
		Apex: model.Apex{
			MX: []string{"10 mail.example.com"}, SPF: []string{"v=spf1 +all"},
			RDAP: &model.RDAP{Expires: &exp},
		},
		Assets: []model.Asset{
			{Name: "example.com", Type: "apex", Alive: true},
			{Name: "dev-api.example.com", Type: "subdomain", Alive: true},
			{Name: "shop.example.com", Type: "subdomain", DNS: model.DNSRecords{Status: "nxdomain", CNAME: "old.herokuapp.com"}},
			{Name: "x.example.com", Type: "subdomain", DNS: model.DNSRecords{Status: "nxdomain", CNAME: "gone.internal.net"}},
			{Name: "www.example.com", Type: "subdomain", Alive: true, Web: &model.WebInfo{
				URL: "https://www.example.com/", Server: "nginx/1.18.0", MissingHeaders: []string{"Content-Security-Policy"},
				TLS: &model.CertInfo{NotAfter: tlsExp, Issuer: "R3"},
			}},
		},
	}
	f := Findings(s, now)
	for _, c := range []struct{ sev, title string }{
		{"high", "SPF allows every sender"},
		{"high", "Domain expires in under 7 days"},
		{"medium", "No DMARC record"},
		{"low", "Dangling CNAME (Heroku)"},
		{"low", "Dangling CNAME"},
		{"low", "Sensitive-sounding host"},
		{"medium", "TLS certificate expires in under 14 days"},
		{"low", "Missing security headers"},
		{"info", "Server banner"},
	} {
		if !has(f, c.sev, c.title) {
			t.Errorf("missing %s finding %q", c.sev, c.title)
		}
	}
	if f[0].Severity != "high" || f[0].ID != "F001" {
		t.Errorf("ordering/IDs wrong: %+v", f[0])
	}
}

func TestExpiredCertificateIsHighSeverity(t *testing.T) {
	now := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	s := &model.Snapshot{
		Domain: "example.com",
		Assets: []model.Asset{
			{Name: "www.example.com", Type: "subdomain", Alive: true, Web: &model.WebInfo{
				URL: "https://www.example.com/",
				TLS: &model.CertInfo{NotAfter: now.Add(-30 * 24 * time.Hour), Issuer: "R3"},
			}},
		},
	}
	f := Findings(s, now)
	if !has(f, "high", "TLS certificate has expired") {
		t.Fatalf("expired certificate should be high severity, got: %+v", f)
	}
	if has(f, "medium", "expires in under 14 days") {
		t.Fatalf("expired certificate must not be reported as nearing expiry: %+v", f)
	}
}

func TestQuietDomain(t *testing.T) {
	s := &model.Snapshot{Domain: "example.com", Apex: model.Apex{
		SPF: []string{"v=spf1 -all"}, DMARC: "v=DMARC1; p=reject", NS: []string{"a", "b"}}}
	if f := Findings(s, time.Now()); len(f) != 0 {
		t.Fatalf("expected no findings, got %+v", f)
	}
}

func TestNoDNSDataDoesNotInventFindings(t *testing.T) {
	s := &model.Snapshot{Domain: "nope.example", Assets: []model.Asset{{Name: "nope.example", Type: "apex"}}}
	f := Findings(s, time.Now())
	if len(f) != 1 || f[0].Severity != "info" || strings.Contains(f[0].Title, "SPF") {
		t.Fatalf("expected a single info finding, got %+v", f)
	}
	s.Apex.LookupErrors = 3
	f = Findings(s, time.Now())
	if len(f) != 1 || !strings.Contains(f[0].Title, "lookups failed") {
		t.Fatalf("expected lookup-failure finding, got %+v", f)
	}
}
