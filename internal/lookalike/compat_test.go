package lookalike

import (
	"fmt"
	"testing"
	"time"

	"osintmap/internal/model"
	"osintmap/internal/scoring"
)

// legacyScore is a verbatim copy of the pre-refactor look-alike scorer.
func legacyScore(c *model.LookalikeCandidate, now time.Time) {
	c.Score, c.Level, c.Notes = 0, "none", nil
	if !c.Registered {
		return
	}
	score := 25
	c.Notes = append(c.Notes, "domain is registered")
	if len(c.A)+len(c.AAAA) > 0 {
		score += 10
		c.Notes = append(c.Notes, "resolves to an IP address (active site or parking)")
	}
	if len(c.MX) > 0 {
		score += 25
		c.Notes = append(c.Notes, "has MX records: can receive and likely send mail as a look-alike")
	}
	if c.LatestCert != nil {
		if now.Sub(*c.LatestCert) <= FreshCertDays*24*time.Hour {
			c.FreshCert = true
			score += 20
			c.Notes = append(c.Notes, fmt.Sprintf("TLS certificate issued in the last %d days", FreshCertDays))
		} else {
			score += 5
			c.Notes = append(c.Notes, "has a certificate in Certificate Transparency logs")
		}
	}
	switch c.Technique {
	case "homoglyph":
		if c.Unicode != "" {
			score += 10
			c.Notes = append(c.Notes, "uses non-Latin look-alike characters (IDN homograph)")
		} else {
			score += 5
		}
	case "combosquat":
		score += 5
	}
	if c.DNSErrors > 0 {
		c.Notes = append(c.Notes, "some DNS queries failed; result may be incomplete")
	}
	if score > 100 {
		score = 100
	}
	c.Score = score
	switch {
	case c.LikelyOwned:
		c.Level = "owned"
	case score >= 70:
		c.Level = "high"
	case score >= 45:
		c.Level = "medium"
	default:
		c.Level = "low"
	}
}

func TestLookalikeScoreMatchesLegacyOracle(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	cert := now.Add(-3 * 24 * time.Hour)
	oldCert := now.Add(-90 * 24 * time.Hour)
	cases := []model.LookalikeCandidate{
		{Domain: "exmple.com", Registered: true, A: []string{"1.1.1.1"}, MX: []string{"mx.test."}, LatestCert: &cert, Technique: "homoglyph", Unicode: "е"},
		{Domain: "example-login.com", Registered: true, NS: []string{"ns.test."}, Technique: "omission"},
		{Domain: "notregistered.test", Technique: "homoglyph"},
		{Domain: "owned.test", Registered: true, MX: []string{"mx.test."}, LikelyOwned: true},
		{Domain: "oldcert.test", Registered: true, LatestCert: &oldCert, Technique: "combosquat", DNSErrors: 2},
		{Domain: "homoglyph-ascii.test", Registered: true, Technique: "homoglyph"},
	}
	for i, tc := range cases {
		want := tc
		got := tc
		legacyScore(&want, now)
		Score(&got, now)
		if got.Score != want.Score || got.Level != want.Level || fmt.Sprint(got.Notes) != fmt.Sprint(want.Notes) || got.FreshCert != want.FreshCert {
			t.Errorf("case %d (%s) changed:\n got %d/%s/%v fresh=%v\nwant %d/%s/%v fresh=%v",
				i, tc.Domain, got.Score, got.Level, got.Notes, got.FreshCert,
				want.Score, want.Level, want.Notes, want.FreshCert)
		}
		a := Assess(&tc, now)
		if a.Score != want.Score || a.Level != want.Level {
			t.Errorf("case %d assessment %d/%s vs legacy %d/%s", i, a.Score, a.Level, want.Score, want.Level)
		}
		if a.Subject.Kind != "lookalike" || (want.Score > 0 && len(a.Factors) == 0) {
			t.Errorf("case %d incomplete assessment %+v", i, a)
		}
		for _, f := range a.Factors {
			if f.Severity == "" || f.Confidence == "" {
				t.Errorf("case %d factor missing models: %+v", i, f)
			}
		}
		if a.Score == 0 && a.Severity != scoring.SeverityNone {
			t.Errorf("case %d zero score severity %s", i, a.Severity)
		}
	}
}
