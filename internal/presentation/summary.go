package presentation

import (
	"fmt"
	"sort"
	"strings"
	"time"

	cases "osintmap/internal/cases"
	"osintmap/internal/coverage"
	"osintmap/internal/evidence"
	"osintmap/internal/model"
	"osintmap/internal/priority"
	"osintmap/internal/relation"
	"osintmap/internal/repro"
	"osintmap/internal/sources"
)

// Input carries the existing investigation artefacts to the view layer. Every
// field is optional; nil/empty simply means "not available in this
// investigation", which is rendered explicitly rather than filled with
// invented values.
type Input struct {
	Generated       time.Time
	ReportID        string
	Kind            string
	Folder          string
	Provenance      []evidence.Provenance
	Investigation   *relation.Investigation
	Reliability     []sources.Reliability
	Disagreements   []sources.Disagreement
	Priorities      []priority.Score
	Recommendations []priority.AnnotatedRecommendation
	Coverage        *coverage.Coverage
	Repro           *repro.Manifest
	Case            *cases.Report
}

// Meta is report metadata, all taken from real fields.
type Meta struct {
	ReportID        string `json:"report_id"`
	Target          string `json:"target"`
	InvestigationID string `json:"investigation_id"`
	Status          string `json:"status"`
	Type            string `json:"type"`
	Generated       string `json:"generated"`
	ToolVersion     string `json:"tool_version"`
	CollectedFrom   string `json:"collected_from"`
	CollectedTo     string `json:"collected_to"`
}

// Executive is the executive summary. Each field is a count of existing data.
type Executive struct {
	TotalEvidence   int    `json:"total_evidence"`
	UniqueEntities  int    `json:"unique_entities"`
	SourcesUsed     int    `json:"sources_used"`
	Verified        int    `json:"verified"`
	Unverified      int    `json:"unverified"`
	Conflicting     int    `json:"conflicting"`
	IntegrityStatus string `json:"integrity_status"`
	Heading         string `json:"heading"`
	Narrative       string `json:"narrative"`
}

// Bucket is one bar in a distribution chart. Value is always a real count.
type Bucket struct {
	Label string `json:"label"`
	Value int    `json:"value"`
	Color int    `json:"color"`
}

// Metric is a labelled value with a short factual detail.
type Metric struct {
	Label  string `json:"label"`
	Value  string `json:"value"`
	Detail string `json:"detail"`
}

// FindingLine is a presentation-ready finding; no new severity logic.
type FindingLine struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Category   string `json:"category"`
	Asset      string `json:"asset"`
	Title      string `json:"title"`
	Evidence   string `json:"evidence"`
}

// SourceLine combines a recorded source result with its reliability rating.
type SourceLine struct {
	Name           string  `json:"name"`
	Records        int     `json:"records"`
	Status         string  `json:"status"`
	Reliability    float64 `json:"reliability"`
	Level          string  `json:"level"`
	Limitation     string  `json:"limitation"`
	HasReliability bool    `json:"has_reliability"`
}

// ConflictLine is one source disagreement with full provenance.
type ConflictLine struct {
	ID      string   `json:"id"`
	Field   string   `json:"field"`
	Entity  string   `json:"entity"`
	Values  []string `json:"values"`
	Why     string   `json:"why"`
	Sources string   `json:"sources"`
}

// EventLine is one chronologically ordered event. Time is always from an
// existing timestamp field; empty means the source did not report one.
type EventLine struct {
	Time      string `json:"time"`
	Category  string `json:"category"`
	Detail    string `json:"detail"`
	Reference string `json:"reference"`
}

// RelationshipLine is one existing relationship, with observed/inferred kept.
type RelationshipLine struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Type        string `json:"type"`
	Confidence  string `json:"confidence"`
	Observed    bool   `json:"observed"`
	Evidence    string `json:"evidence"`
	Note        string `json:"note"`
}

// PriorityLine is one existing explainable priority score.
type PriorityLine struct {
	ID     string  `json:"id"`
	Entity string  `json:"entity"`
	Value  float64 `json:"value"`
	Level  string  `json:"level"`
	Why    string  `json:"why"`
}

// RecommendationLine is one passive next step with its analyst decision.
type RecommendationLine struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Action string `json:"action"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// CoverageLine is one capability status from the coverage engine.
type CoverageLine struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	Explanation string `json:"explanation"`
}

// Summary is the single structured view model consumed by TXT, HTML, PDF and
// the dashboard. It contains only aggregations of existing data.
type Summary struct {
	Meta            Meta                 `json:"meta"`
	RiskLevel       string               `json:"risk_level"` // honest label; qualifies incomplete collection
	Executive       Executive            `json:"executive"`
	Metrics         []Metric             `json:"metrics"`
	Distribution    []Bucket             `json:"distribution"`
	EvidenceStatus  []Bucket             `json:"evidence_status"`
	Confidence      []Bucket             `json:"confidence"`
	Findings        []FindingLine        `json:"findings"`
	Sources         []SourceLine         `json:"sources"`
	Conflicts       []ConflictLine       `json:"conflicts"`
	Timeline        []EventLine          `json:"timeline"`
	Relationships   []RelationshipLine   `json:"relationships"`
	Priorities      []PriorityLine       `json:"priorities"`
	Recommendations []RecommendationLine `json:"recommendations"`
	Coverage        []CoverageLine       `json:"coverage"`
	Limitations     []string             `json:"limitations"`
	FinalAssessment string               `json:"final_assessment"`
	Methodology     []string             `json:"methodology"`
}

const unavailable = "Not available in this investigation."

func stamp(t time.Time) string {
	if t.IsZero() {
		return unavailable
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func shortHash(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// CollectionIncomplete reports whether the investigation has recorded reasons
// it may not have seen the whole picture: failed/partial sources, failed DNS
// lookups or the scorer's own incompleteness notes.
func CollectionIncomplete(snap *model.Snapshot, failedSources int) bool {
	if snap == nil {
		return false
	}
	if failedSources > 0 || snap.Apex.LookupErrors > 0 {
		return true
	}
	return snap.Risk != nil && len(snap.Risk.Incomplete) > 0
}

// RiskLabel is the single, honest label for a risk level across text, HTML,
// PDF and the dashboard. A zero score from an incomplete collection must never
// be presented as a confirmed "safe" result.
func RiskLabel(level string, score int, incomplete bool) string {
	if incomplete && (score == 0 || strings.EqualFold(strings.TrimSpace(level), "none")) {
		return "none observed - collection incomplete"
	}
	if strings.TrimSpace(level) == "" {
		return "not computed"
	}
	return level
}

func countBucket(m map[string]int, colors map[string]int) []Bucket {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Bucket, 0, len(keys))
	for _, k := range keys {
		c, ok := colors[k]
		if !ok {
			c = 4
		}
		out = append(out, Bucket{Label: k, Value: m[k], Color: c})
	}
	return out
}

// Build derives a presentation summary. It deliberately performs no detection,
// scoring or collection: it reads fields that the investigation engine already
// produced and counts them deterministically.
func Build(snap *model.Snapshot, in Input) Summary {
	s := Summary{
		Limitations: []string{
			"Findings and scores are heuristic assessments of collected data, not verdicts about a target.",
			"An uncollected source or failed provider is not a negative finding.",
			"Evidence hashes establish byte integrity of recorded content, not authenticity of the original source.",
			"Shared infrastructure never proves common ownership or control.",
		},
		Methodology: []string{
			"Passive collection from public DNS, certificate transparency and registration services.",
			"Every conclusion is linked to a recorded evidence identifier where one exists.",
			"Source reliability and priority scores use documented, weighted factors.",
			"Historical comparisons suppress removals explained by failed collection.",
		},
	}
	if snap == nil {
		s.Meta.Target, s.Meta.Status, s.Meta.Type = unavailable, "no data", "unknown"
		s.Meta.Generated = stamp(in.Generated)
		s.Executive.Heading = "No investigation data is available."
		s.Executive.Narrative = unavailable
		s.FinalAssessment = unavailable
		return s
	}

	kind := in.Kind
	if kind == "" {
		kind = "scan"
	}
	reportID := in.ReportID
	if reportID == "" {
		reportID = snap.Domain + " / " + stamp(snap.StartedAt)
	}
	status := "complete"
	failed := 0
	for _, src := range snap.Sources {
		if src.Error != "" || src.Partial {
			failed++
		}
	}
	incomplete := CollectionIncomplete(snap, failed)
	if incomplete {
		status = "partial collection"
	}
	// The investigation ID is a real identifier supplied by the caller (the
	// stored scan ID or report folder), never the target domain/email. When no
	// identifier exists, say so explicitly instead of printing the target twice.
	investigationID := in.ReportID
	if investigationID == "" {
		investigationID = "not available"
	}
	s.Meta = Meta{ReportID: reportID, Target: snap.Domain, InvestigationID: investigationID,
		Status: status, Type: kind, Generated: stamp(in.Generated), ToolVersion: snap.Tool,
		CollectedFrom: stamp(snap.StartedAt), CollectedTo: stamp(snap.FinishedAt)}

	verified := 0
	for _, e := range snap.Evidence {
		if e.SHA256 != "" && !e.FetchedAt.IsZero() && e.Source != "" {
			verified++
		}
	}
	unverified := len(snap.Evidence) - verified
	conflicts := len(in.Disagreements)
	for _, p := range in.Provenance {
		if p.Quality != nil {
			conflicts += p.Quality.ConflictCount
		}
	}
	// "Unique entities" always means distinct entities derived from the stored
	// snapshot. The relationship graph is display-capped (MaxNodes) and is not
	// used here, so this metric can never report a rendering limit as a count.
	seen := map[string]bool{}
	seen["domain:"+snap.Domain] = true
	for _, a := range snap.Assets {
		seen["host:"+a.Name] = true
		for _, ip := range a.DNS.IPs() {
			seen["ip:"+ip] = true
		}
		if a.DNS.CNAME != "" {
			seen["cname:"+a.DNS.CNAME] = true
		}
	}
	for _, ns := range snap.Apex.NS {
		seen["ns:"+ns] = true
	}
	for _, mx := range snap.Apex.MX {
		seen["mx:"+mx] = true
	}
	entities := len(seen)
	integrity := "SHA-256 recorded for " + fmt.Sprint(verified) + " evidence record(s)"
	if in.Repro != nil && in.Repro.IntegrityHash != "" {
		integrity += "; reproducibility manifest " + shortHash(in.Repro.IntegrityHash)
	}
	s.Executive = Executive{
		TotalEvidence: len(snap.Evidence), UniqueEntities: entities, SourcesUsed: len(snap.Sources),
		Verified: verified, Unverified: unverified, Conflicting: conflicts,
		IntegrityStatus: integrity,
		Heading:         "Investigation summary",
		Narrative: fmt.Sprintf("This investigation recorded %d evidence record(s) across %d unique entities from %d source result(s). %d finding(s) were reported by the analysis engine. %d source result(s) were failed or partial and are not interpreted as negative findings. Incomplete collection means no detected indicators are not a confirmed absence of risk.",
			len(snap.Evidence), entities, len(snap.Sources), len(snap.Findings), failed),
	}

	alive := 0
	for _, a := range snap.Assets {
		if a.Alive {
			alive++
		}
	}
	risk := "not computed"
	level := ""
	if snap.Risk != nil {
		risk = fmt.Sprintf("%d/100", snap.Risk.Overall)
		level = RiskLabel(snap.Risk.Level, snap.Risk.Overall, incomplete)
		s.RiskLevel = level
	}
	high, med, low, info := 0, 0, 0, 0
	for _, f := range snap.Findings {
		switch strings.ToLower(f.Severity) {
		case model.SevHigh:
			high++
		case model.SevMedium:
			med++
		case model.SevLow:
			low++
		default:
			info++
		}
	}
	relCount, pathCount := 0, 0
	if in.Investigation != nil {
		relCount = len(in.Investigation.Relationships)
		pathCount = len(in.Investigation.Paths)
	}
	gapCount := 0
	if in.Coverage != nil {
		gapCount = len(in.Coverage.Gaps)
	}
	s.Metrics = []Metric{
		{"HOSTS", fmt.Sprint(len(snap.Assets)), fmt.Sprintf("%d alive", alive)},
		{"FINDINGS", fmt.Sprint(len(snap.Findings)), fmt.Sprintf("%d high, %d medium, %d low, %d info", high, med, low, info)},
		{"RISK", risk, "heuristic score" + map[bool]string{true: " (" + level + ")", false: ""}[level != ""]},
		{"EVIDENCE", fmt.Sprint(len(snap.Evidence)), fmt.Sprintf("%d with complete integrity fields", verified)},
		{"SOURCES", fmt.Sprint(len(snap.Sources)), fmt.Sprintf("%d failed or partial", failed)},
		{"RELATIONSHIPS", fmt.Sprint(relCount), "evidence-backed links"},
		{"PATHS", fmt.Sprint(pathCount), "bounded investigation paths"},
		{"BLIND SPOTS", fmt.Sprint(gapCount), "documented coverage gaps"},
	}

	// Entity distribution: use the relationship graph when present, otherwise
	// count the entity kinds that actually exist in the snapshot.
	if in.Investigation != nil && len(in.Investigation.Graph.Nodes) > 0 {
		m := map[string]int{}
		for _, n := range in.Investigation.Graph.Nodes {
			m[n.Type]++
		}
		s.Distribution = countBucket(m, map[string]int{"domain": 0, "host": 1, "ip": 2, "cname": 3, "ns": 4, "mx": 4, "certificate": 2, "lookalike": 1, "email": 3})
	} else {
		m := map[string]int{"domain": 1, "host": len(snap.Assets), "ip": 0, "ns": len(snap.Apex.NS), "mx": len(snap.Apex.MX)}
		for _, a := range snap.Assets {
			m["ip"] += len(a.DNS.IPs())
			if a.DNS.CNAME != "" {
				m["cname"]++
			}
		}
		s.Distribution = countBucket(m, map[string]int{"domain": 0, "host": 1, "ip": 2, "cname": 3, "ns": 4, "mx": 4})
	}

	if len(in.Provenance) > 0 {
		m := map[string]int{}
		for _, p := range in.Provenance {
			m[string(p.Status)]++
		}
		s.EvidenceStatus = countBucket(m, map[string]int{"collected": 0, "partial": 3, "failed": 2, "unavailable": 2, "not_attempted": 4, "unknown": 4})
	} else {
		m := map[string]int{"complete integrity fields": verified}
		if unverified > 0 {
			m["incomplete integrity fields"] = unverified
		}
		s.EvidenceStatus = countBucket(m, map[string]int{"complete integrity fields": 0, "incomplete integrity fields": 2})
	}

	cm := map[string]int{}
	for _, f := range snap.Findings {
		c := strings.ToLower(f.Confidence)
		if c == "" {
			c = "not reported"
		}
		cm[c]++
	}
	s.Confidence = countBucket(cm, map[string]int{"high": 0, "medium": 3, "low": 2, "not reported": 4})

	for _, f := range snap.Findings {
		s.Findings = append(s.Findings, FindingLine{ID: f.ID, Severity: f.Severity,
			Confidence: f.Confidence, Category: f.Category, Asset: f.Asset,
			Title: f.Title, Evidence: strings.Join(f.Evidence, ", ")})
	}

	relByName := map[string]sources.Reliability{}
	for _, r := range in.Reliability {
		relByName[r.SourceID] = r
	}
	for _, src := range snap.Sources {
		st := "ok"
		if src.Error != "" {
			st = "failed"
		} else if src.Partial {
			st = "partial"
			if strings.Contains(strings.ToLower(src.PartialReason), "rate limit") {
				st = "rate-limited"
			}
		}
		line := SourceLine{Name: src.Name, Records: src.Count, Status: st}
		if r, ok := relByName[src.Name]; ok {
			line.Reliability, line.Level, line.HasReliability = r.Score, r.Level, true
			if len(r.Limitations) > 0 {
				line.Limitation = strings.Join(r.Limitations, "; ")
			}
		}
		s.Sources = append(s.Sources, line)
	}

	for _, d := range in.Disagreements {
		var vals []string
		for _, v := range d.Values {
			vals = append(vals, v.Source+": "+v.Value)
		}
		s.Conflicts = append(s.Conflicts, ConflictLine{ID: d.ID, Field: d.Field,
			Entity: d.Entity, Values: vals, Why: d.Explanation, Sources: strings.Join(d.Sources, ", ")})
	}

	// Timeline uses only real timestamps: snapshot window, evidence collection
	// times and the report generation time.
	if !snap.StartedAt.IsZero() {
		s.Timeline = append(s.Timeline, EventLine{snap.StartedAt.UTC().Format(time.RFC3339), "investigation", "Investigation initialised", snap.Domain})
	}
	for _, e := range snap.Evidence {
		if e.FetchedAt.IsZero() {
			continue
		}
		s.Timeline = append(s.Timeline, EventLine{e.FetchedAt.UTC().Format(time.RFC3339), "evidence", e.Kind + " observation recorded (" + e.ID + ")", e.Source})
	}
	if !snap.FinishedAt.IsZero() {
		s.Timeline = append(s.Timeline, EventLine{snap.FinishedAt.UTC().Format(time.RFC3339), "collection", "Collection completed", snap.Domain})
	}
	for _, src := range snap.Sources {
		if src.Error != "" {
			// Use the same RFC3339 UTC format as every other event so the
			// lexicographic sort below preserves real chronological order. The
			// snapshot records only a collection window, so the start timestamp
			// is used; no per-source failure time is fabricated.
			if snap.StartedAt.IsZero() {
				continue
			}
			t := snap.StartedAt.UTC().Format(time.RFC3339)
			s.Timeline = append(s.Timeline, EventLine{t, "source-failure", src.Name + ": " + src.Error, src.Name})
		}
	}
	if !in.Generated.IsZero() {
		s.Timeline = append(s.Timeline, EventLine{in.Generated.UTC().Format(time.RFC3339), "report", "Report generated", reportID})
	}
	sort.SliceStable(s.Timeline, func(i, j int) bool { return s.Timeline[i].Time < s.Timeline[j].Time })
	if len(s.Timeline) > 40 {
		s.Timeline = append([]EventLine{s.Timeline[0]}, s.Timeline[len(s.Timeline)-39:]...)
	}

	if in.Investigation != nil {
		for _, r := range in.Investigation.Relationships {
			mark := "inferred"
			if r.Observed {
				mark = "observed"
			}
			s.Relationships = append(s.Relationships, RelationshipLine{ID: r.ID, Source: r.SourceEntity,
				Destination: r.DestEntity, Type: r.Type, Confidence: r.Confidence,
				Observed: r.Observed, Evidence: strings.Join(r.Evidence, ", "), Note: mark})
		}
	}

	for _, p := range in.Priorities {
		s.Priorities = append(s.Priorities, PriorityLine{ID: p.ID, Entity: p.Entity,
			Value: p.Value, Level: p.Level, Why: p.Reasoning})
	}
	for _, a := range in.Recommendations {
		line := RecommendationLine{ID: a.Recommendation.ID, Title: a.Recommendation.Title,
			Action: a.Recommendation.PassiveAction, Status: "no decision"}
		if a.Decision != nil {
			line.Status = a.Decision.Status
			if a.Decision.DismissReason != "" {
				line.Reason = a.Decision.DismissReason
			} else {
				line.Reason = a.Decision.Note
			}
		}
		s.Recommendations = append(s.Recommendations, line)
	}
	if in.Coverage != nil {
		for _, c := range in.Coverage.Capabilities {
			s.Coverage = append(s.Coverage, CoverageLine{ID: c.ID, Name: c.Name,
				Status: string(c.Status), Explanation: c.Explanation})
		}
	}

	s.FinalAssessment = fmt.Sprintf("%d finding(s) across %d asset(s); analysis risk level %q (heuristic). %d evidence record(s) were collected, %d with complete integrity fields. No conclusion about malicious activity is inferred from associations alone.",
		len(snap.Findings), len(snap.Assets), level, len(snap.Evidence), verified)
	return s
}
