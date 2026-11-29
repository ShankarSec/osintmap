package analyze

import (
	"testing"
	"time"

	"osintmap/internal/model"
)

func TestConfidenceRules(t *testing.T) {
	cases := []struct {
		cat, sev, title, want string
	}{
		{"takeover", "high", "Possible subdomain takeover (Heroku)", "high"},
		{"takeover", "medium", "Possible subdomain takeover, unconfirmed (X)", "medium"},
		{"takeover", "low", "Dangling CNAME", "low"},
		{"tls", "low", "TLS certificate expires in under 30 days", "medium"},
		{"tls", "medium", "TLS certificate expires in under 14 days", "medium"},
		{"tls", "high", "TLS certificate has expired", "high"},
		{"tls", "low", "Serves HTTP without HTTPS", "high"},
		{"headers", "low", "Missing security headers", "high"},
		{"exposure", "low", "Sensitive-sounding host is publicly resolvable", "low"},
		{"registration", "high", "Domain expires in under 7 days", "high"},
		{"registration", "medium", "Domain expires in under 30 days", "medium"},
		{"registration", "high", "Domain registration has expired", "high"},
		{"email-auth", "medium", "SPF is neutral (?all)", "high"},
		{"email-auth", "info", "SPF could not be evaluated", "low"},
		{"dns", "info", "Wildcard DNS is enabled", "low"},
		{"leaks", "high", "Credentials exposed", "medium"},
	}
	for _, c := range cases {
		if got := ConfidenceFor(model.Finding{Category: c.cat, Severity: c.sev, Title: c.title}); got != c.want {
			t.Errorf("%s/%s %q: got %s want %s", c.cat, c.sev, c.title, got, c.want)
		}
	}
}

// Every finding Findings() returns must carry a confidence.
func TestEveryFindingHasConfidence(t *testing.T) {
	s := &model.Snapshot{Domain: "example.com", Apex: model.Apex{NS: []string{"ns1.example.net"}, MX: []string{"10 mail.example.com"}, WildcardUnknown: true, RDAPError: "x"},
		Assets: []model.Asset{{Name: "example.com", Type: "apex", Alive: true}}}
	fs := Findings(s, time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC))
	if len(fs) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range fs {
		if f.Confidence == "" {
			t.Errorf("no confidence: %+v", f)
		}
	}
}
