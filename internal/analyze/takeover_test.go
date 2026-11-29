package analyze

import (
	"testing"
	"time"

	"osintmap/internal/model"
)

func takeoverSev(t *testing.T, cname, status string) string {
	t.Helper()
	b := &builder{}
	a := &model.Asset{Name: "x.example.com", DNS: model.DNSRecords{Status: "nxdomain", CNAME: cname, CNAMEStatus: status}}
	assetFindings(b, a, "example.com", time.Now())
	for _, f := range b.out {
		if f.Category == "takeover" {
			return f.Severity
		}
	}
	return ""
}

// BUG-002 matrix: severity depends on provider signal and confirmation.
func TestTakeoverMatrix(t *testing.T) {
	cases := []struct{ cname, status, want string }{
		{"p.trafficmanager.net", "exists", ""},         // NODATA misread as NXDOMAIN
		{"p.trafficmanager.net", "nxdomain", "medium"}, // confirmed
		{"p.trafficmanager.net", "", "low"},            // unconfirmed
		{"p.trafficmanager.net", "unknown", "low"},
		{"a.azurewebsites.net", "nxdomain", "high"},
		{"x.github.io", "", "low"}, // fingerprint-only provider
		{"x.herokuapp.com", "", "low"},
		{"x.netlify.app", "", "low"},
		{"d1.cloudfront.net", "", "low"},
		{"host.unknown-vendor.net", "", "low"},
	}
	for _, c := range cases {
		if got := takeoverSev(t, c.cname, c.status); got != c.want {
			t.Errorf("%s/%s: got %q want %q", c.cname, c.status, got, c.want)
		}
	}
}
