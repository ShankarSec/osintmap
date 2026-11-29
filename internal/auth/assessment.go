package auth

import "osintmap/internal/scoring"

// AuthAssessment is the additive, independently evaluated authentication
// picture attached to an email result when a resolver is supplied. It is
// omitempty in JSON so existing reports remain byte-identical when the feature
// is not enabled.
type AuthAssessment struct {
	SPF        SPFOutcome              `json:"spf"`
	DMARC      DMARCOutcome            `json:"dmarc"`
	DKIM       []DKIMObservation       `json:"dkim,omitempty"`
	Timeline   Timeline                `json:"timeline"`
	Assessment *scoring.RiskAssessment `json:"assessment,omitempty"`
}
