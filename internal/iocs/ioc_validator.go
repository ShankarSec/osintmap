package iocs

import (
	"net"
	"regexp"
	"strings"

	"osintmap/internal/scoring"
)

var (
	percentRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	b64ishRe  = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)
)

// Validator detects malformed, defanged, encoded, duplicate and suspicious
// indicators. It returns the indicator with its validation status and an
// optional shared-scoring RiskFactor for quality defects.
type Validator struct {
	seen map[string]bool
}

func NewValidator() *Validator { return &Validator{seen: map[string]bool{}} }

func (v *Validator) Validate(in Indicator) (Indicator, *scoring.RiskFactor) {
	if v.seen == nil {
		v.seen = map[string]bool{}
	}
	key := string(in.Type) + "|" + strings.ToLower(in.Value)
	if v.seen[key] {
		in.Validation, in.Reason, in.Confidence = Duplicate, "duplicate indicator", "high"
		return in, factor(in, "IOC-DUPLICATE", 2, scoring.SeverityInfo, scoring.ConfidenceHigh, "duplicate indicator")
	}
	v.seen[key] = true

	if reason := malformed(in); reason != "" {
		in.Validation, in.Reason, in.Confidence = Malformed, reason, "high"
		return in, factor(in, "IOC-MALFORMED", 5, scoring.SeverityMedium, scoring.ConfidenceHigh, reason)
	}
	raw := strings.ToLower(in.Value)
	if percentRe.MatchString(raw) || b64ishRe.MatchString(raw) || strings.Contains(raw, "hxxp") {
		in.Validation, in.Reason, in.Confidence = Encoded, "indicator is encoded or defanged and needs decoding before matching", "low"
		return in, factor(in, "IOC-ENCODED", 3, scoring.SeverityLow, scoring.ConfidenceLow, in.Reason)
	}
	if in.Validation == DefangedValue {
		return in, nil
	}
	if reason := suspicious(in); reason != "" {
		in.Validation, in.Reason, in.Confidence = Suspicious, reason, "medium"
		return in, factor(in, "IOC-SUSPICIOUS", 6, scoring.SeverityLow, scoring.ConfidenceMedium, reason)
	}
	in.Validation, in.Confidence = Valid, "high"
	return in, nil
}

func malformed(in Indicator) string {
	v := strings.ToLower(in.Value)
	switch in.Type {
	case TypeMD5, TypeSHA1, TypeSHA256, TypeSHA512:
		want := map[Type]int{TypeMD5: 32, TypeSHA1: 40, TypeSHA256: 64, TypeSHA512: 128}[in.Type]
		if len(v) != want {
			return "hash length does not match the declared algorithm"
		}
	case TypeIPv4:
		ip := net.ParseIP(v)
		if ip == nil || ip.To4() == nil {
			return "malformed IPv4 address"
		}
	case TypeIPv6:
		if net.ParseIP(v) == nil {
			return "malformed IPv6 address"
		}
	case TypeDomain, TypeHostname:
		if strings.Contains(v, "..") || strings.HasPrefix(v, ".") || strings.HasSuffix(v, ".") {
			return "malformed domain labels"
		}
	case TypeURL:
		if !strings.Contains(v, "://") {
			return "malformed URL scheme"
		}
	}
	return ""
}

func suspicious(in Indicator) string {
	v := strings.ToLower(in.Value)
	switch in.Type {
	case TypeDomain, TypeHostname:
		if strings.Contains(v, "xn--") {
			return "internationalised domain may hide confusable characters"
		}
	case TypeFilename:
		if strings.Count(v, ".") >= 2 && strings.Contains(v, "exe") {
			return "double extension can disguise an executable"
		}
	case TypeUsername:
		for _, u := range []string{"admin", "root", "administrator", "system"} {
			if strings.Contains(v, u) {
				return "privileged account name in indicator"
			}
		}
	case TypeMD5, TypeSHA1, TypeSHA256, TypeSHA512:
		if len(v) > 0 && strings.Count(v, string(v[0])) == len(v) {
			return "zero-entropy hash is not a plausible file indicator"
		}
	}
	return ""
}

func factor(in Indicator, code string, points int, sev scoring.Severity, conf scoring.Confidence, reason string) *scoring.RiskFactor {
	return &scoring.RiskFactor{
		Code: code, Category: "Indicators",
		RawPoints: points, Points: points,
		Severity: sev, Confidence: conf,
		Text:        string(in.Type) + ": " + in.Value,
		Explanation: reason + " (" + in.Source + ")",
		Evidence: []scoring.Evidence{
			scoring.NewEvidence("ioc", in.Source, in.Value),
			scoring.NewEvidence("hash", "sha256:"+in.RawSHA256, in.RawHash),
		},
	}
}

// Engine returns the shared scoring engine used for IOC quality findings.
func Engine() *scoring.Engine {
	return scoring.NewEngine(scoring.EngineConfig{
		Name: "ioc-quality", Order: []string{"Indicators"},
		Caps: map[string]int{"Indicators": 30}, MaxScore: 100,
		Sort: scoring.SortPoints,
	})
}

// Assess validates a set of indicators and returns the shared RiskAssessment.
func Assess(items []Indicator, subject scoring.Subject) ([]Indicator, *scoring.RiskAssessment) {
	v := NewValidator()
	e := Engine()
	out := make([]Indicator, 0, len(items))
	for _, in := range items {
		validated, f := v.Validate(in)
		out = append(out, validated)
		if f != nil {
			e.Add(*f)
		}
	}
	a := e.Assessment()
	a.Subject = subject
	a.Explanation = scoring.BuildExplanation(a)
	return out, &a
}
