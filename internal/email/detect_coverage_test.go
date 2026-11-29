package email

import "testing"

func TestKnownBrandCoverage(t *testing.T) {
	d := DefaultDetector()
	brands := []string{"Microsoft", "Google", "PayPal", "Amazon", "GitHub", "Apple", "Dropbox", "Slack", "Okta", "DocuSign"}
	for _, b := range brands {
		if got, ok := d.BrandInName(b+" account security", "attacker.example"); !ok || got == "" {
			t.Errorf("brand %q was not detected", b)
		}
	}
}

func TestHomographCoverage(t *testing.T) {
	d := DefaultDetector()
	cases := []string{"mіcrosoft.com", "gооgle.com", "pаypal.com"}
	for _, c := range cases {
		if got, ok := d.LookalikeOf(c); !ok || got == "" {
			t.Errorf("homograph %q not flagged", c)
		}
	}
}

func TestLinkExtractionLimits(t *testing.T) {
	p := &parsed{Text: "https://example.com http://x.com mailto:a@b.com javascript:alert(1) data:text/html,..."}
	extractLinks(p)
	got := map[string]bool{}
	for _, l := range p.Links {
		got[l.URL] = true
	}
	for _, u := range []string{"https://example.com", "http://x.com", "mailto:a@b.com"} {
		if !got[u] {
			t.Errorf("expected link %q extracted; got %#v", u, got)
		}
	}
	for _, u := range []string{"javascript:alert(1)", "data:text/html,..."} {
		if got[u] {
			t.Errorf("unsafe scheme %q was extracted", u)
		}
	}
}
