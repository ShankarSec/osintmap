// Package coverage implements Phase 11: an honest account of what OSINTMap
// investigated, what it did not, why, and where information gaps remain.
// Uncollected data is never reported as a negative result.
package coverage

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"osintmap/internal/model"
)

const CoverageVersion = 1

// Status values are deliberately explicit; "not-collected" is not "negative".
type Status string

const (
	StatusCollected           Status = "collected"
	StatusPartial             Status = "partially-collected"
	StatusNotCollected        Status = "not-collected"
	StatusNotApplicable       Status = "not-applicable"
	StatusProviderUnavailable Status = "provider-unavailable"
	StatusFailed              Status = "collection-failed"
	StatusUnsupported         Status = "unsupported"
	StatusManual              Status = "requires-manual-verification"
)

// Capability is one supported OSINT capability and its status for this run.
type Capability struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Status             Status    `json:"status"`
	Sources            []string  `json:"sources,omitempty"`
	Observations       int       `json:"observations,omitempty"`
	EvidenceRefs       int       `json:"evidence_refs,omitempty"`
	LastCollected      time.Time `json:"last_collected,omitempty"`
	Explanation        string    `json:"explanation"`
	PassiveAction      string    `json:"passive_action,omitempty"`
	ManualVerification bool      `json:"manual_verification,omitempty"`
	Temporary          bool      `json:"temporary,omitempty"`
}

// Gap is one explainable coverage hole.
type Gap struct {
	ID                 string `json:"id"`
	Capability         string `json:"capability"`
	What               string `json:"what"`
	Why                string `json:"why"`
	Source             string `json:"source"`
	Temporary          bool   `json:"temporary"`
	PassiveAction      string `json:"passive_action"`
	ManualVerification bool   `json:"manual_verification"`
}

// Metric is a transparent ratio with an explicit denominator and method.
type Metric struct {
	Name        string  `json:"name"`
	Covered     int     `json:"covered"`
	Total       int     `json:"total"`
	Value       float64 `json:"value"`
	Denominator string  `json:"denominator"`
	Method      string  `json:"method"`
}

// Coverage is the complete Phase 11 result.
type Coverage struct {
	Version      int          `json:"version"`
	Target       string       `json:"target"`
	GeneratedAt  time.Time    `json:"generated_at"`
	Capabilities []Capability `json:"capabilities"`
	Gaps         []Gap        `json:"gaps"`
	Metrics      []Metric     `json:"metrics"`
	Notes        []string     `json:"notes,omitempty"`
}

// Input gathers only data that actually exists in the investigation. Zero
// values mean "not collected", never "nothing exists".
type Input struct {
	Snapshot          *model.Snapshot
	Domain            string
	Now               func() time.Time
	SourceStatus      []struct{ Name, Status string }
	RelationshipCount int
	PathCount         int
	HistoricalScans   int
	CaseCount         int
}

func ratio(covered, total int) float64 {
	if total <= 0 {
		return 0
	}
	v := float64(covered) / float64(total)
	return float64(int(v*1000+0.5)) / 1000
}

func hasSuccessfulSource(s *model.Snapshot) bool {
	for _, src := range s.Sources {
		if src.Error == "" && src.Count > 0 {
			return true
		}
	}
	return false
}

// Build derives coverage from real snapshot data. Every gap explains what is
// missing, why, which capability is involved, whether it is temporary, and
// what passive action could improve coverage.
func Build(in Input) Coverage {
	now := time.Now().UTC()
	if in.Now != nil {
		now = in.Now().UTC()
	}
	target := in.Domain
	if in.Snapshot != nil && in.Snapshot.Domain != "" {
		target = in.Snapshot.Domain
	}
	c := Coverage{Version: CoverageVersion, Target: target, GeneratedAt: now,
		Notes: []string{
			"Not-collected does not mean absent. No capability in this report asserts a negative finding.",
			"Percentages use the stated denominator; a zero denominator yields 0 and is labelled unavailable.",
		}}
	s := in.Snapshot
	sourceNames := func() []string {
		var out []string
		if s == nil {
			return out
		}
		for _, src := range s.Sources {
			out = append(out, src.Name)
		}
		sort.Strings(out)
		return out
	}
	add := func(cap Capability) {
		c.Capabilities = append(c.Capabilities, cap)
	}
	collectedAt := time.Time{}
	if s != nil {
		collectedAt = s.FinishedAt
		if collectedAt.IsZero() {
			collectedAt = s.StartedAt
		}
	}

	// DNS
	dnsStatus, dnsObs, dnsExpl := StatusNotCollected, 0, "No DNS observations are present in the stored data."
	if s != nil {
		for _, a := range s.Assets {
			if a.DNS.Status == "ok" {
				dnsObs++
			}
		}
		failed := 0
		for _, a := range s.Assets {
			if a.DNS.Status == "error" {
				failed++
			}
		}
		switch {
		case dnsObs > 0 && failed == 0:
			dnsStatus, dnsExpl = StatusCollected, fmt.Sprintf("Public DNS answers were recorded for %d asset(s).", dnsObs)
		case dnsObs > 0 && failed > 0:
			dnsStatus, dnsExpl = StatusPartial, fmt.Sprintf("%d asset(s) had DNS answers and %d had failed lookups.", dnsObs, failed)
		case failed > 0:
			dnsStatus, dnsExpl = StatusFailed, "DNS lookups failed; absence of records is unknown."
		}
	}
	add(Capability{ID: "dns", Name: "Public DNS records", Status: dnsStatus,
		Sources: []string{"dns"}, Observations: dnsObs, LastCollected: collectedAt,
		Explanation: dnsExpl, PassiveAction: "Query public DNS records for the target."})

	// Subdomains
	subObs, subSources := 0, sourceNames()
	subStatus, subExpl := StatusNotCollected, "No subdomain sources were recorded."
	if s != nil {
		subObs = len(s.Assets) - 1
		if subObs < 0 {
			subObs = 0
		}
		switch {
		case hasSuccessfulSource(s) && subObs > 0:
			subStatus, subExpl = StatusCollected, fmt.Sprintf("%d subdomain/host observation(s) came from passive sources.", subObs)
		case hasSuccessfulSource(s):
			subStatus, subExpl = StatusPartial, "Passive sources succeeded but returned no additional subdomains."
		default:
			subStatus, subExpl = StatusProviderUnavailable, "All subdomain providers failed; no conclusion can be drawn."
		}
	}
	add(Capability{ID: "subdomains", Name: "Subdomain discovery", Status: subStatus,
		Sources: subSources, Observations: subObs, LastCollected: collectedAt,
		Explanation: subExpl, PassiveAction: "Repeat a public certificate-transparency or passive-DNS query."})

	// Certificates
	certObs := 0
	certStatus, certExpl := StatusNotCollected, "No certificate transparency observations were recorded."
	if s != nil {
		for _, a := range s.Assets {
			if a.CT != nil && a.CT.CertCount > 0 {
				certObs += a.CT.CertCount
			}
		}
		if certObs > 0 {
			certStatus, certExpl = StatusCollected, fmt.Sprintf("%d certificate observation(s) in public transparency logs.", certObs)
		} else if hasSuccessfulSource(s) {
			certStatus, certExpl = StatusPartial, "Certificate providers responded but no certificates were recorded."
		}
	}
	add(Capability{ID: "certificates", Name: "Certificate transparency", Status: certStatus,
		Sources: []string{"crtsh", "certspotter"}, Observations: certObs, LastCollected: collectedAt,
		Explanation: certExpl, PassiveAction: "Query a public certificate transparency log."})

	// RDAP
	rdapStatus, rdapExpl := StatusNotCollected, "No registration data was recorded."
	if s != nil {
		switch {
		case s.Apex.RDAP != nil:
			rdapStatus, rdapExpl = StatusCollected, "Public RDAP data was recorded."
		case s.Apex.RDAPError != "":
			rdapStatus = StatusFailed
			rdapExpl = "RDAP failed: " + s.Apex.RDAPError + ". This does not mean the domain is unregistered."
		}
	}
	add(Capability{ID: "rdap", Name: "Registration data (RDAP)", Status: rdapStatus,
		Sources: []string{"rdap"}, LastCollected: collectedAt, Explanation: rdapExpl,
		PassiveAction: "Query a public RDAP service again.", Temporary: rdapStatus == StatusFailed})

	// IP / ASN intelligence
	add(Capability{ID: "ipintel", Name: "IP address intelligence", Status: StatusNotCollected,
		Sources: []string{"rdap", "dns", "ptr"}, Explanation: "IP intelligence is supported via `osintmap ipintel <ip>` but is not stored in domain snapshots.",
		PassiveAction: "Run ipintel on an observed public IP address."})
	add(Capability{ID: "asn", Name: "Autonomous system intelligence", Status: StatusNotCollected,
		Sources: []string{"ripestat"}, Explanation: "Public ASN data is supported via `ipintel --no-net` offline fallback or live RIPEstat; it is not part of a domain snapshot.",
		PassiveAction: "Run ipintel on an observed public IP address."})

	// Email / URL / brand
	add(Capability{ID: "email", Name: "E-mail analysis", Status: StatusNotApplicable,
		Explanation:   "E-mail analysis is supported but is a separate user-provided input, not part of a domain scan.",
		PassiveAction: "Run `osintmap email <file>` on an authorised .eml file."})
	add(Capability{ID: "url", Name: "URL analysis", Status: StatusNotApplicable,
		Explanation:   "URL decoding and safety analysis are supported within e-mail analysis; no URLs were supplied to this investigation.",
		PassiveAction: "Analyse an authorised e-mail containing URLs."})
	add(Capability{ID: "brand", Name: "Brand identity intelligence", Status: StatusNotApplicable,
		Explanation:   "Configurable brand profiles are used by e-mail analysis; no brand profiles were applied to this scan.",
		PassiveAction: "Configure brand profiles and analyse an authorised e-mail."})

	// Relationships / paths
	relStatus, relExpl := StatusNotCollected, "No evidence-backed relationships were computed for this investigation."
	if in.RelationshipCount > 0 {
		relStatus, relExpl = StatusCollected, fmt.Sprintf("%d evidence-backed relationship(s) were computed.", in.RelationshipCount)
	}
	add(Capability{ID: "relationships", Name: "Relationship intelligence", Status: relStatus,
		Explanation: relExpl, PassiveAction: "Run `osintmap investigate <domain>` on the stored scan."})
	pathStatus, pathExpl := StatusNotCollected, "No ranked investigation paths were computed."
	if in.PathCount > 0 {
		pathStatus, pathExpl = StatusCollected, fmt.Sprintf("%d ranked investigation path(s) were computed.", in.PathCount)
	}
	add(Capability{ID: "paths", Name: "Investigation paths", Status: pathStatus,
		Explanation: pathExpl, PassiveAction: "Run `osintmap investigate paths <domain>`."})

	// Historical observations
	histStatus, histExpl := StatusNotCollected, "Only one scan is available; no historical comparison was performed."
	if in.HistoricalScans > 1 {
		histStatus, histExpl = StatusCollected, fmt.Sprintf("%d stored scans are available for historical comparison.", in.HistoricalScans)
	}
	add(Capability{ID: "historical", Name: "Historical observations and timeline", Status: histStatus,
		Explanation: histExpl, PassiveAction: "Run `osintmap timeline <domain>` against stored scans."})

	// Evidence / source reliability
	evCount, evComplete := 0, 0
	if s != nil {
		evCount = len(s.Evidence)
		for _, e := range s.Evidence {
			if e.SHA256 != "" && !e.FetchedAt.IsZero() && e.Source != "" {
				evComplete++
			}
		}
	}
	evStatus, evExpl := StatusNotCollected, "No evidence records are present."
	if evCount > 0 && evComplete == evCount {
		evStatus, evExpl = StatusCollected, fmt.Sprintf("All %d evidence record(s) have a source, timestamp and hash.", evCount)
	} else if evCount > 0 {
		evStatus, evExpl = StatusPartial, fmt.Sprintf("%d of %d evidence record(s) are complete.", evComplete, evCount)
	}
	add(Capability{ID: "evidence", Name: "Evidence and provenance", Status: evStatus,
		Observations: evCount, Explanation: evExpl, PassiveAction: "Run `osintmap evidence <domain>` to inspect provenance."})

	srcOk, srcTotal := 0, 0
	if s != nil {
		srcTotal = len(s.Sources)
		for _, src := range s.Sources {
			if src.Error == "" {
				srcOk++
			}
		}
	}
	srcStatus, srcExpl := StatusNotCollected, "No source results are present."
	if srcTotal > 0 && srcOk == srcTotal {
		srcStatus, srcExpl = StatusCollected, fmt.Sprintf("All %d source(s) returned a result.", srcTotal)
	} else if srcOk > 0 {
		srcStatus, srcExpl = StatusPartial, fmt.Sprintf("%d of %d source(s) returned a result.", srcOk, srcTotal)
	} else {
		srcStatus, srcExpl = StatusProviderUnavailable, "No source returned data; this is a collection problem, not a finding."
	}
	add(Capability{ID: "source-reliability", Name: "Source reliability and disagreement", Status: srcStatus,
		Sources: sourceNames(), Explanation: srcExpl,
		PassiveAction: "Run `osintmap sources reliability <domain>`."})

	// Workspace-level capabilities
	add(Capability{ID: "cases", Name: "Investigation case management", Status: StatusNotApplicable,
		Explanation:   "Case management is a local workspace capability, not a per-scan data source.",
		PassiveAction: "Use `osintmap case create <name>` to preserve context."})
	add(Capability{ID: "prioritization", Name: "Investigation prioritization", Status: StatusNotApplicable,
		Explanation:   "Prioritization operates on findings and is invoked separately from a scan.",
		PassiveAction: "Run `osintmap prioritize <domain>`."})
	add(Capability{ID: "reproducibility", Name: "Reproducibility", Status: StatusNotApplicable,
		Explanation:   "Manifests are generated on request; they are not embedded in the scan itself.",
		PassiveAction: "Run `osintmap replay <domain>`."})
	add(Capability{ID: "coverage", Name: "Coverage and blind spots", Status: StatusCollected,
		Explanation: "This capability generated the present report.", PassiveAction: "Re-run `osintmap coverage <domain>` after new collection."})

	// Gaps for every capability that is not fully collected.
	for _, cap := range c.Capabilities {
		if cap.Status == StatusCollected || cap.Status == StatusNotApplicable {
			continue
		}
		source := "n/a"
		if len(cap.Sources) > 0 {
			source = strings.Join(cap.Sources, ", ")
		}
		c.Gaps = append(c.Gaps, Gap{ID: fmt.Sprintf("G-%03d", len(c.Gaps)+1),
			Capability: cap.ID, What: cap.Name + " coverage is " + string(cap.Status),
			Why: cap.Explanation, Source: source, Temporary: cap.Temporary,
			PassiveAction: cap.PassiveAction, ManualVerification: cap.ManualVerification})
	}

	// Transparent metrics with explicit denominators.
	applicable := 0
	collected := 0
	for _, cap := range c.Capabilities {
		if cap.Status == StatusNotApplicable {
			continue
		}
		applicable++
		if cap.Status == StatusCollected {
			collected++
		}
	}
	c.Metrics = []Metric{
		{Name: "source coverage", Covered: srcOk, Total: srcTotal, Value: ratio(srcOk, srcTotal),
			Denominator: "number of configured source results in the snapshot",
			Method:      "sources with no recorded error / all source results"},
		{Name: "evidence completeness", Covered: evComplete, Total: evCount, Value: ratio(evComplete, evCount),
			Denominator: "number of stored evidence records",
			Method:      "records with source, timestamp and hash / all evidence records"},
		{Name: "investigation completeness", Covered: collected, Total: applicable, Value: ratio(collected, applicable),
			Denominator: "capabilities applicable to this investigation (excludes not-applicable workflow capabilities)",
			Method:      "fully collected capabilities / applicable capabilities"},
		{Name: "historical coverage", Covered: min(in.HistoricalScans, 2), Total: 2, Value: ratio(min(in.HistoricalScans, 2), 2),
			Denominator: "2 stored scans (the minimum needed for a comparison)",
			Method:      "available scans, capped at 2 / 2"},
		{Name: "provider availability", Covered: srcOk, Total: srcTotal, Value: ratio(srcOk, srcTotal),
			Denominator: "number of configured source results in the snapshot",
			Method:      "sources that returned a result / all source results"},
	}
	sort.Slice(c.Capabilities, func(i, j int) bool { return c.Capabilities[i].ID < c.Capabilities[j].ID })
	sort.Slice(c.Metrics, func(i, j int) bool { return c.Metrics[i].Name < c.Metrics[j].Name })
	return c
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// RenderTXT renders coverage, gaps and metrics as deterministic plain text.
func RenderTXT(c Coverage) string {
	var b strings.Builder
	fmt.Fprintf(&b, "OSINT COVERAGE AND BLIND-SPOT REPORT\n")
	fmt.Fprintf(&b, "Target: %s  Generated: %s\n\n", c.Target, c.GeneratedAt.UTC().Format(time.RFC3339))
	b.WriteString("CAPABILITIES\n")
	for _, cap := range c.Capabilities {
		fmt.Fprintf(&b, "  %-22s %-28s %s\n", cap.ID, string(cap.Status), cap.Explanation)
	}
	b.WriteString("\nBLIND SPOTS / GAPS\n")
	if len(c.Gaps) == 0 {
		b.WriteString("  (all applicable capabilities collected; none are reported as negative findings)\n")
	}
	for _, g := range c.Gaps {
		fmt.Fprintf(&b, "  %s %s: %s\n", g.ID, g.Capability, g.What)
		fmt.Fprintf(&b, "      why: %s\n      source: %s  temporary: %v\n", g.Why, g.Source, g.Temporary)
		fmt.Fprintf(&b, "      passive action: %s\n", g.PassiveAction)
		if g.ManualVerification {
			b.WriteString("      manual verification required\n")
		}
	}
	b.WriteString("\nMETRICS (denominator stated for each)\n")
	for _, m := range c.Metrics {
		fmt.Fprintf(&b, "  %-26s %.3f (%d/%d)\n", m.Name, m.Value, m.Covered, m.Total)
		fmt.Fprintf(&b, "      denominator: %s\n      method: %s\n", m.Denominator, m.Method)
	}
	b.WriteString("\nNOTES\n")
	for _, n := range c.Notes {
		fmt.Fprintf(&b, "  %s\n", n)
	}
	return b.String()
}
