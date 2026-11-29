// Phase 6: bounded, evidence-backed investigation path intelligence.
//
// This file extends the Phase 3 relationship engine. It does not replace it:
// Build, GraphOf and Paths remain unchanged. Ranking is explainable — every
// score is the sum of documented, weighted factors with a stated reason.
package relation

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"osintmap/internal/scoring"
)

// RankWeights documents the path-ranking model. The values sum to 1.0.
var RankWeights = map[string]float64{
	"hop count":          0.15,
	"confidence":         0.20,
	"observed steps":     0.10,
	"evidence quality":   0.20,
	"source reliability": 0.10,
	"evidence freshness": 0.10,
	"corroboration":      0.10,
	"conflict awareness": 0.05,
}

// RankOptions supplies the external evidence/source quality inputs. Missing
// values are not treated as proof; they lower the score and add a warning.
type RankOptions struct {
	EvidenceQuality   map[string]float64 // evidence ID -> [0,1]
	SourceReliability map[string]float64 // source name -> [0,1]
	Now               func() time.Time
}

// ScoreReason is one weighting decision behind a path score.
type ScoreReason struct {
	Factor       string  `json:"factor"`
	Value        float64 `json:"value"`
	Weight       float64 `json:"weight"`
	Contribution float64 `json:"contribution"`
	Explanation  string  `json:"explanation"`
}

// ScoredPath is a path plus its transparent ranking and caveats.
type ScoredPath struct {
	Path        Path          `json:"path"`
	Score       float64       `json:"score"`
	Level       string        `json:"level"`
	Confidence  string        `json:"confidence_label"`
	Reasons     []ScoreReason `json:"reasons"`
	Warnings    []string      `json:"warnings,omitempty"`
	Explanation string        `json:"explanation"`
}

func confidenceValue(c string) float64 {
	switch strings.ToLower(c) {
	case "high":
		return 1
	case "medium":
		return 0.6
	case "low":
		return 0.3
	}
	return 0
}

func round2(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return float64(int(v*100+0.5)) / 100
}

// RankPaths assigns an explainable score to each path. Deterministic ordering
// is guaranteed by sorting on score, then path identity.
func RankPaths(paths []Path, o RankOptions) []ScoredPath {
	now := time.Now().UTC()
	if o.Now != nil {
		now = o.Now().UTC()
	}
	out := make([]ScoredPath, 0, len(paths))
	for _, p := range paths {
		sp := ScoredPath{Path: p}
		var reasons []ScoreReason
		add := func(factor string, value float64, explanation string) {
			value = round2(value)
			w := RankWeights[factor]
			reasons = append(reasons, ScoreReason{Factor: factor, Value: value, Weight: w,
				Contribution: round2(value * w), Explanation: explanation})
		}
		hops := len(p.Relationships)
		if hops == 0 {
			hops = 1
		}
		hopScore := 1.0
		if hops > 1 {
			hopScore = 1.0 - float64(hops-1)/4
			if hopScore < 0.1 {
				hopScore = 0.1
			}
		}
		add("hop count", hopScore, fmt.Sprintf("%d relationship step(s); fewer steps are easier to verify", len(p.Relationships)))

		minConf := 1.0
		for _, r := range p.Relationships {
			if v := confidenceValue(r.Confidence); v < minConf {
				minConf = v
			}
		}
		add("confidence", minConf, "weakest confidence label along the path (high=1, medium=0.6, low=0.3)")

		observed, total := 0, len(p.Relationships)
		for _, r := range p.Relationships {
			if r.Observed {
				observed++
			} else {
				sp.Warnings = append(sp.Warnings, "step "+r.ID+" is inferred, not directly observed")
			}
		}
		obsScore := 1.0
		if total > 0 {
			obsScore = float64(observed) / float64(total)
		}
		add("observed steps", obsScore, fmt.Sprintf("%d of %d step(s) are direct observations", observed, total))

		qualitySum, qualityN := 0.0, 0
		for _, r := range p.Relationships {
			for _, ev := range r.Evidence {
				if q, ok := o.EvidenceQuality[ev]; ok {
					qualitySum += clamp(q)
					qualityN++
				} else {
					sp.Warnings = append(sp.Warnings, "no quality rating available for evidence "+ev)
				}
			}
		}
		if len(p.Relationships) > 0 && qualityN == 0 {
			sp.Warnings = append(sp.Warnings, "path has no rated evidence; evidence quality could not be assessed")
		}
		qualityScore := 0.0
		if qualityN > 0 {
			qualityScore = qualitySum / float64(qualityN)
		}
		add("evidence quality", qualityScore, fmt.Sprintf("average of %d rated evidence record(s)", qualityN))

		relSum, relN := 0.0, 0
		for _, r := range p.Relationships {
			for _, src := range r.Sources {
				base := strings.TrimSuffix(strings.TrimSuffix(src, " (failed)"), " (partial)")
				if q, ok := o.SourceReliability[src]; ok {
					relSum += clamp(q)
					relN++
				} else if q, ok := o.SourceReliability[base]; ok {
					relSum += clamp(q)
					relN++
				} else {
					sp.Warnings = append(sp.Warnings, "no reliability rating for source "+base)
				}
			}
		}
		reliabilityScore := 0.35 // unknown, not zero: absence of a rating is not a failure
		if relN > 0 {
			reliabilityScore = relSum / float64(relN)
		}
		add("source reliability", reliabilityScore, fmt.Sprintf("average reliability of %d rated source(s)", relN))

		freshSum, freshN := 0.0, 0
		for _, r := range p.Relationships {
			if r.Timestamp.IsZero() {
				continue
			}
			age := now.Sub(r.Timestamp)
			switch {
			case age < 0:
				freshSum += 0.4
			case age <= 7*24*time.Hour:
				freshSum += 1
			case age <= 30*24*time.Hour:
				freshSum += 0.7
			case age <= 90*24*time.Hour:
				freshSum += 0.4
			default:
				freshSum += 0.1
			}
			freshN++
		}
		freshScore := 0.0
		if freshN > 0 {
			freshScore = freshSum / float64(freshN)
		} else {
			sp.Warnings = append(sp.Warnings, "no observation timestamps on this path")
		}
		add("evidence freshness", freshScore, fmt.Sprintf("freshness of %d timestamped relationship(s)", freshN))

		distinct := map[string]bool{}
		for _, r := range p.Relationships {
			for _, src := range r.Sources {
				base := strings.TrimSuffix(strings.TrimSuffix(src, " (failed)"), " (partial)")
				if base != "" {
					distinct[base] = true
				}
			}
		}
		corrScore := 0.0
		switch {
		case len(distinct) >= 2:
			corrScore = 1
		case len(distinct) == 1:
			corrScore = 0.5
		default:
			sp.Warnings = append(sp.Warnings, "no source attribution on this path")
		}
		add("corroboration", corrScore, fmt.Sprintf("%d distinct source(s) support this path", len(distinct)))

		conflicts := 0
		for _, r := range p.Relationships {
			if strings.Contains(strings.ToLower(r.Limitations), "multiple sources") ||
				strings.Contains(strings.ToLower(r.Limitations), "conflict") {
				conflicts++
			}
			if r.Type == "shares-ip" || r.Type == "shares-certificate-issuer" {
				sp.Warnings = append(sp.Warnings, "shared infrastructure does not imply common ownership")
			}
		}
		conflictScore := 1.0
		if conflicts > 0 {
			conflictScore = 0.5
			sp.Warnings = append(sp.Warnings, fmt.Sprintf("%d step(s) record a source conflict or disagreement", conflicts))
		}
		add("conflict awareness", conflictScore, "conflicting or unreconciled sources reduce confidence")

		scoreTotal := 0.0
		for _, r := range reasons {
			scoreTotal += r.Contribution
		}
		sp.Score = round2(scoreTotal)
		sp.Reasons = reasons
		switch {
		case sp.Score >= 0.75:
			sp.Level, sp.Confidence = "higher-priority", "moderate-to-high"
		case sp.Score >= 0.5:
			sp.Level, sp.Confidence = "medium-priority", "moderate"
		case sp.Score >= 0.25:
			sp.Level, sp.Confidence = "lower-priority", "low-to-moderate"
		default:
			sp.Level, sp.Confidence = "very-low-priority", "low"
		}
		var parts []string
		for _, r := range reasons {
			parts = append(parts, fmt.Sprintf("%s %.2fx%.2f=%.2f", r.Factor, r.Value, r.Weight, r.Contribution))
		}
		sp.Explanation = strings.Join(parts, "; ") + fmt.Sprintf("; total %.2f (relative priority, not proof of wrongdoing)", sp.Score)
		out = append(out, sp)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return strings.Join(out[i].Path.Entities, "|") < strings.Join(out[j].Path.Entities, "|")
	})
	return out
}

// Assessment returns the shared risk model for a ranked path. The native
// 0..1 Score, factor values, level and explanation remain unchanged.
func (sp ScoredPath) Assessment() *scoring.RiskAssessment {
	severity := scoring.SeverityInfo
	switch sp.Level {
	case "higher-priority":
		severity = scoring.SeverityHigh
	case "medium-priority":
		severity = scoring.SeverityMedium
	case "lower-priority":
		severity = scoring.SeverityLow
	}
	confidence := scoring.ParseConfidence(sp.Confidence)
	evidence := make([]scoring.Evidence, 0)
	for _, r := range sp.Path.Relationships {
		for _, id := range r.Evidence {
			evidence = append(evidence, scoring.NewEvidenceRef(id, "relationship", r.Type, id))
		}
	}
	evidence = scoring.MergeEvidence(evidence)
	factors := make([]scoring.RiskFactor, 0, len(sp.Reasons))
	for _, r := range sp.Reasons {
		pts := int(math.Round(r.Contribution * 100))
		factors = append(factors, scoring.RiskFactor{
			Code:        "PATH-" + strings.ToUpper(strings.ReplaceAll(r.Factor, " ", "_")),
			Category:    "Path",
			RawPoints:   pts,
			Points:      pts,
			Effective:   r.Contribution,
			Severity:    severity,
			Confidence:  confidence,
			Text:        r.Explanation,
			Explanation: r.Explanation,
			Evidence:    evidence,
		})
	}
	conf, confScore := scoring.MergeConfidence(factors)
	id := strings.Join(sp.Path.Entities, ">")
	return &scoring.RiskAssessment{
		Subject:         scoring.Subject{Kind: "path", ID: id, Name: id},
		Score:           int(math.Round(sp.Score * 100)),
		Normalized:      sp.Score,
		Level:           sp.Level,
		Severity:        severity,
		Confidence:      conf,
		ConfidenceScore: confScore,
		Factors:         factors,
		Evidence:        evidence,
		Explanation:     sp.Explanation,
		Limitations:     append([]string(nil), sp.Warnings...),
		GeneratedAt:     time.Now().UTC(),
	}
}

func clamp(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// ExploreOptions bounds graph exploration. Zero values use safe defaults.
type ExploreOptions struct {
	Ctx      context.Context
	Start    string
	MaxHops  int
	MaxNodes int
	MaxEdges int
	MaxPaths int
}

// Exploration is the result of a bounded exploration. Truncation is reported
// explicitly; a truncated result is never presented as complete.
type Exploration struct {
	Paths             []Path   `json:"paths"`
	Truncated         bool     `json:"truncated"`
	Reasons           []string `json:"reasons,omitempty"`
	VisitedNodes      int      `json:"visited_nodes"`
	CyclesSkipped     int      `json:"cycles_skipped"`
	DuplicatesSkipped int      `json:"duplicates_skipped"`
	InvalidSkipped    int      `json:"invalid_skipped"`
}

// Explore performs bounded breadth-first traversal with per-path cycle
// detection. Unlike Paths it does not use a global seen set, so alternative
// routes to the same entity are preserved; limits keep it safe for large graphs.
func Explore(rels []Relationship, o ExploreOptions) Exploration {
	ctx := o.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	maxHops, maxNodes, maxEdges, maxPaths := o.MaxHops, o.MaxNodes, o.MaxEdges, o.MaxPaths
	if maxHops <= 0 {
		maxHops = 4
	}
	if maxNodes <= 0 {
		maxNodes = 200
	}
	if maxEdges <= 0 {
		maxEdges = 1000
	}
	if maxPaths <= 0 {
		maxPaths = 200
	}
	adj := map[string][]Relationship{}
	byID := map[string]bool{}
	var invalid, duplicates int
	for _, r := range rels {
		if r.SourceEntity == "" || r.DestEntity == "" {
			invalid++
			continue
		}
		if byID[r.ID] {
			duplicates++
			continue
		}
		byID[r.ID] = true
		adj[r.SourceEntity] = append(adj[r.SourceEntity], r)
		rev := r
		rev.SourceEntity, rev.DestEntity = r.DestEntity, r.SourceEntity
		adj[r.DestEntity] = append(adj[r.DestEntity], rev)
	}
	for k := range adj {
		sort.Slice(adj[k], func(i, j int) bool { return adj[k][i].ID < adj[k][j].ID })
	}
	type state struct {
		end     string
		path    []Relationship
		visited map[string]bool
	}
	queue := []state{{end: o.Start, visited: map[string]bool{o.Start: true}}}
	visitedNodes := map[string]bool{o.Start: true}
	seenPaths := map[string]bool{}
	res := Exploration{}
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			res.Truncated = true
			res.Reasons = append(res.Reasons, "exploration cancelled: "+err.Error())
			break
		}
		cur := queue[0]
		queue = queue[1:]
		if len(cur.path) >= maxHops {
			continue
		}
		for _, r := range adj[cur.end] {
			if len(res.Paths) >= maxPaths || len(visitedNodes) >= maxNodes || len(res.Paths)*maxHops >= maxEdges {
				res.Truncated = true
				res.Reasons = append(res.Reasons, fmt.Sprintf("limit reached: paths<=%d nodes<=%d edges<=%d", maxPaths, maxNodes, maxEdges))
				break
			}
			if cur.visited[r.DestEntity] {
				res.CyclesSkipped++
				continue
			}
			nextPath := append(append([]Relationship{}, cur.path...), r)
			entities := []string{o.Start}
			for _, link := range nextPath {
				entities = append(entities, link.DestEntity)
			}
			key := strings.Join(entities, ">") + "|"
			for _, link := range nextPath {
				key += link.ID + ","
			}
			if seenPaths[key] {
				res.DuplicatesSkipped++
				continue
			}
			seenPaths[key] = true
			visitedNodes[r.DestEntity] = true
			nextVisited := make(map[string]bool, len(cur.visited)+1)
			for k, v := range cur.visited {
				nextVisited[k] = v
			}
			nextVisited[r.DestEntity] = true
			var parts []string
			for _, link := range nextPath {
				mark := "observed"
				if !link.Observed {
					mark = "inferred"
				}
				parts = append(parts, fmt.Sprintf("%s --[%s, %s confidence, %s]--> %s (%s)",
					link.SourceEntity, link.Type, link.Confidence, mark, link.DestEntity, link.Explanation))
			}
			res.Paths = append(res.Paths, Path{Entities: entities, Relationships: nextPath,
				Explanation: strings.Join(parts, "\n")})
			queue = append(queue, state{end: r.DestEntity, path: nextPath, visited: nextVisited})
		}
	}
	res.VisitedNodes = len(visitedNodes)
	res.InvalidSkipped = invalid
	res.DuplicatesSkipped += duplicates
	return res
}

// Investigation is the machine-readable, integrated Phase 6 output.
type Investigation struct {
	Start          string         `json:"start"`
	Graph          Graph          `json:"graph"`
	Relationships  []Relationship `json:"relationships"`
	Paths          []ScoredPath   `json:"paths"`
	Exploration    Exploration    `json:"exploration"`
	Warnings       []string       `json:"warnings,omitempty"`
	Explainability string         `json:"explainability"`
}

// BuildInvestigation combines the Phase 3 graph with bounded exploration and
// explainable ranking. It is additive and does not modify Phase 3 results.
func BuildInvestigation(rels []Relationship, start string, ex ExploreOptions, rank RankOptions) Investigation {
	ex.Start = start
	exp := Explore(rels, ex)
	scored := RankPaths(exp.Paths, rank)
	warnings := []string{
		"Relationship evidence is point-in-time; an infrastructure association never proves ownership.",
	}
	warnings = append(warnings, exp.Reasons...)
	graph := GraphOf(rels, Options{MaxNodes: ex.MaxNodes})
	return Investigation{Start: start, Graph: graph, Relationships: rels, Paths: scored,
		Exploration: exp, Warnings: warnings,
		Explainability: "Each score is a weighted sum of documented factors (see reasons). Relative priority only; not a verdict about malicious activity."}
}

// HumanReadable renders an investigation as deterministic plain text.
func HumanReadable(inv Investigation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "INVESTIGATION GRAPH: %s\n", inv.Start)
	fmt.Fprintf(&b, "  %d relationships, %d nodes, %d paths (truncated=%v)\n",
		len(inv.Relationships), len(inv.Graph.Nodes), len(inv.Paths), inv.Exploration.Truncated)
	for i, p := range inv.Paths {
		fmt.Fprintf(&b, "PATH %d: %.2f (%s)\n", i+1, p.Score, p.Level)
		fmt.Fprintf(&b, "  %s\n", strings.Join(p.Path.Entities, " -> "))
		fmt.Fprintf(&b, "  score: %s\n", p.Explanation)
		for _, w := range p.Warnings {
			fmt.Fprintf(&b, "  warning: %s\n", w)
		}
		for _, r := range p.Reasons {
			fmt.Fprintf(&b, "  factor %-20s %.2f x %.2f = %.2f (%s)\n", r.Factor, r.Value, r.Weight, r.Contribution, r.Explanation)
		}
	}
	for _, w := range inv.Warnings {
		fmt.Fprintf(&b, "NOTE: %s\n", w)
	}
	return b.String()
}
