package lookalike

import (
	"fmt"
	"strings"
	"time"

	"osintmap/internal/model"
	"osintmap/internal/scoring"
)

const FreshCertDays = 30

// Assess turns a look-alike candidate into the shared risk model. The weights
// and notes are exactly those used by the original Score implementation.
func Assess(c *model.LookalikeCandidate, now time.Time) *scoring.RiskAssessment {
	engine := scoring.NewEngine(scoring.EngineConfig{Name: "lookalike", MaxScore: 100, Sort: scoring.SortNone})
	add := func(code string, points int, sev scoring.Severity, conf scoring.Confidence, text string) {
		engine.Add(scoring.RiskFactor{
			Code: code, Category: "Lookalikes", RawPoints: points, Points: points,
			Severity: sev, Confidence: conf, Text: text, Explanation: text,
			Evidence: []scoring.Evidence{scoring.NewEvidenceRef("lookalike:"+c.Domain, "domain", "lookalike", Display(*c))},
		})
	}
	a := engine.Assessment()
	a.Subject = scoring.Subject{Kind: "lookalike", ID: c.Domain, Name: Display(*c)}
	if !c.Registered {
		a.Score, a.Level, a.Severity = 0, "none", scoring.SeverityNone
		a.Explanation = "domain is not registered"
		return &a
	}
	add("LOOK-REGISTERED", 25, scoring.SeverityMedium, scoring.ConfidenceHigh, "domain is registered")
	if len(c.A)+len(c.AAAA) > 0 {
		add("LOOK-RESOLVES", 10, scoring.SeverityLow, scoring.ConfidenceHigh, "resolves to an IP address (active site or parking)")
	}
	if len(c.MX) > 0 {
		add("LOOK-MX", 25, scoring.SeverityHigh, scoring.ConfidenceHigh, "has MX records: can receive and likely send mail as a look-alike")
	}
	if c.LatestCert != nil {
		if now.Sub(*c.LatestCert) <= FreshCertDays*24*time.Hour {
			c.FreshCert = true
			add("LOOK-FRESH-CERT", 20, scoring.SeverityHigh, scoring.ConfidenceHigh,
				fmt.Sprintf("TLS certificate issued in the last %d days", FreshCertDays))
		} else {
			add("LOOK-CERT", 5, scoring.SeverityLow, scoring.ConfidenceMedium, "has a certificate in Certificate Transparency logs")
		}
	}
	switch c.Technique {
	case "homoglyph":
		if c.Unicode != "" {
			add("LOOK-HOMOGRAPH", 10, scoring.SeverityMedium, scoring.ConfidenceHigh, "uses non-Latin look-alike characters (IDN homograph)")
		} else {
			f := scoring.RiskFactor{Code: "LOOK-HOMOGRAPH", Category: "Lookalikes", RawPoints: 5, Points: 5,
				Severity: scoring.SeverityLow, Confidence: scoring.ConfidenceMedium,
				Explanation: "uses a homoglyph technique"}
			f.Evidence = []scoring.Evidence{scoring.NewEvidenceRef("lookalike:"+c.Domain, "domain", "lookalike", Display(*c))}
			engine.Add(f)
		}
	case "combosquat":
		f := scoring.RiskFactor{Code: "LOOK-COMBOSQUAT", Category: "Lookalikes", RawPoints: 5, Points: 5,
			Severity: scoring.SeverityLow, Confidence: scoring.ConfidenceMedium,
			Explanation: "uses a combosquat technique"}
		f.Evidence = []scoring.Evidence{scoring.NewEvidenceRef("lookalike:"+c.Domain, "domain", "lookalike", Display(*c))}
		engine.Add(f)
	}
	if c.DNSErrors > 0 {
		add("LOOK-DNS-ERRORS", 0, scoring.SeverityInfo, scoring.ConfidenceLow, "some DNS queries failed; result may be incomplete")
	}

	a = engine.Assessment()
	a.Subject = scoring.Subject{Kind: "lookalike", ID: c.Domain, Name: Display(*c)}
	notes := make([]string, 0, len(a.Factors))
	for _, f := range a.Factors {
		if f.Text != "" {
			notes = append(notes, f.Text)
		}
	}
	a.Explanation = strings.Join(notes, "\n")
	a.Verdict = a.Level
	switch {
	case c.LikelyOwned:
		a.Level, a.Severity = "owned", scoring.SeverityNone
	case a.Score >= 70:
		a.Level, a.Severity = "high", scoring.SeverityHigh
	case a.Score >= 45:
		a.Level, a.Severity = "medium", scoring.SeverityMedium
	default:
		a.Level, a.Severity = "low", scoring.SeverityLow
	}
	return &a
}

// Score rates one registered candidate. It now delegates to Assess and copies
// the shared result back into the legacy candidate fields.
func Score(c *model.LookalikeCandidate, now time.Time) {
	a := Assess(c, now)
	c.Score, c.Level, c.Notes = a.Score, a.Level, nil
	if !c.Registered {
		c.Score, c.Level = 0, "none"
		return
	}
	for _, f := range a.Factors {
		if f.Text != "" {
			c.Notes = append(c.Notes, f.Text)
		}
	}
}
