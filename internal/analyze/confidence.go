package analyze

import (
	"strings"

	"osintmap/internal/model"
)

// ConfidenceFor rates how well the collected evidence supports a finding. It
// is deliberately separate from severity and is decided in one place so the
// rules stay consistent:
//
//   - info-level findings: low (context, not a confirmed problem)
//   - takeover: follows the verification level (confirmed NXDOMAIN on a
//     provider with a reliable signature = high; ambiguous signature = medium;
//     dangling/unconfirmed = low)
//   - TLS certificate expiry, registration expiry: high when expired or
//     imminent, medium when merely approaching (dates can be stale or redacted)
//   - sensitive-sounding hostnames: low (guessed from the name only)
//   - third-party leak data: medium (a provider's claim, may be old)
//   - everything else directly observed (headers, SPF/DMARC, DNS, TLS state): high
func ConfidenceFor(f model.Finding) string {
	if f.Severity == model.SevInfo {
		return "low"
	}
	switch f.Category {
	case "takeover":
		switch f.Severity {
		case model.SevHigh:
			return "high"
		case model.SevMedium:
			return "medium"
		}
		return "low"
	case "tls":
		if strings.Contains(f.Title, "expires in under") {
			return "medium"
		}
		return "high"
	case "registration":
		switch f.Severity {
		case model.SevHigh:
			return "high"
		case model.SevMedium:
			return "medium"
		}
		return "low"
	case "exposure":
		if strings.Contains(f.Title, "Sensitive-sounding") {
			return "low"
		}
		return "high"
	case "leaks":
		return "medium"
	case "headers", "email-auth", "dns":
		return "high"
	}
	return "medium"
}
