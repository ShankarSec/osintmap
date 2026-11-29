package correlation

import (
	"strings"

	"osintmap/internal/iocs"
)

// Relationships projects findings into the shared relationship vocabulary so
// correlation results can be visualised with the same graph code as IOC links.
func Relationships(findings []Finding) []iocs.Relationship {
	out := make([]iocs.Relationship, 0, len(findings))
	for _, f := range findings {
		verb := iocs.RelRelatedTo
		switch {
		case strings.Contains(f.Reason, "shared url"):
			verb = iocs.RelReferences
		case strings.Contains(f.Reason, "shared hash") || strings.Contains(f.Reason, "shared attachment"):
			verb = iocs.RelUses
		case strings.Contains(f.Reason, "shared ip"):
			verb = iocs.RelCommunicatesWith
		case f.Kind == "cross-campaign":
			verb = iocs.RelRelatedTo
		}
		out = append(out, iocs.Relationship{
			From: f.From, To: f.To, Type: verb, Source: f.Kind,
			Evidence: f.Evidence,
		})
	}
	return out
}
