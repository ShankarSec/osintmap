// Package score turns findings, look-alike domains and leak matches into
// bounded, explainable 0-100 risk scores.
//
// Design rules (so scores stay meaningful on both tiny and huge domains):
//
//  1. Rules are grouped into four categories: Leaks, Lookalikes,
//     DNS/Auth and Exposure. Inside one category, repeated hits count less and
//     less (each next hit is worth 70% of the previous one) and the category
//     total is capped. A pile of low findings can therefore never reach 100.
//  2. An asset's score is the sum of its capped categories, limited to 100.
//  3. The domain score is NOT an average (averaging dilutes one critical host
//     among hundreds of quiet ones). It is the highest asset score plus a
//     small, logarithmically growing penalty for every additional distinct
//     high-risk asset, capped at MaxPenalty.
//  4. Every point is attached to a human-readable reason.
package score

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"osintmap/internal/defang"
	"osintmap/internal/model"
	"osintmap/internal/scoring"
)

const (
	CatLeaks     = "Leaks"
	CatLookalike = "Lookalikes"
	CatDNSAuth   = "DNS/Auth"
	CatExposure  = "Exposure"

	// HighRiskThreshold is the asset score from which an asset counts as high risk.
	HighRiskThreshold = 50
	MaxPenalty        = 15
	decay             = 0.7
)

// Caps limit how many points one category can contribute to one asset.
var Caps = map[string]int{CatLeaks: 35, CatLookalike: 25, CatDNSAuth: 30, CatExposure: 30}

var catOrder = []string{CatLeaks, CatLookalike, CatDNSAuth, CatExposure}

// Level names a 0-100 score.
func Level(score int) string {
	switch {
	case score >= 75:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	case score >= 1:
		return "low"
	}
	return "none"
}

// canonicalSeverity normalises an externally supplied severity label to the
// lowercase form used throughout the scoring framework. severity matching in
// this package is exact, so a mixed-case value would otherwise fall through
// sevPoints as a zero-point finding and be silently dropped by compute.add.
func canonicalSeverity(sev string) string {
	return string(scoring.ParseSeverity(sev))
}

// canonicalCategory normalises an externally supplied category label for the
// same reason: category matching in categoryOf and hasLeakFindings is exact.
func canonicalCategory(cat string) string {
	return strings.ToLower(strings.TrimSpace(cat))
}

func categoryOf(findingCat string) string {
	switch canonicalCategory(findingCat) {
	case "leaks":
		return CatLeaks
	case "email-auth", "dns", "registration":
		return CatDNSAuth
	}
	return CatExposure // takeover, exposure, tls, headers, anything new
}

func sevPoints(sev, findingCat string) int {
	p := 0
	switch canonicalSeverity(sev) {
	case model.SevHigh:
		p = 25
	case model.SevMedium:
		p = 12
	case model.SevLow:
		p = 4
	}
	if canonicalCategory(findingCat) == "takeover" && canonicalSeverity(sev) == model.SevHigh {
		p = 30
	}
	return p
}

type hit struct {
	cat      string
	sev      string
	points   int
	text     string
	id       string
	evidence []scoring.Evidence
}

func confidenceFromSeverity(sev string) scoring.Confidence {
	switch canonicalSeverity(sev) {
	case model.SevHigh:
		return scoring.ConfidenceHigh
	case model.SevMedium:
		return scoring.ConfidenceMedium
	case model.SevLow:
		return scoring.ConfidenceLow
	}
	return scoring.ConfidenceUnknown
}

// domainEngine is the shared-scoring adapter for the domain/asset engine.
// Its parameters are the exact values used by the original implementation.
func domainEngine() *scoring.Engine {
	return scoring.NewEngine(scoring.EngineConfig{
		Name:     "domain-risk",
		Order:    catOrder,
		Caps:     Caps,
		MaxScore: 100,
		Decay:    decay,
		Sort:     scoring.SortRaw,
	})
}

type computed struct {
	report      *model.RiskReport
	assessments []scoring.RiskAssessment
	domain      scoring.RiskAssessment
}

// Compute scores every asset and the domain as a whole. It is a pure function
// of the snapshot, so the same snapshot always yields the same report.
func Compute(s *model.Snapshot) *model.RiskReport {
	return compute(s).report
}

// Assess returns the same scoring decisions in the shared RiskAssessment
// model. It is additive: Compute keeps its original output byte-for-byte.
func Assess(s *model.Snapshot) []scoring.RiskAssessment {
	return compute(s).assessments
}

// DomainAssess returns one shared assessment for the domain-level score.
func DomainAssess(s *model.Snapshot) scoring.RiskAssessment {
	return compute(s).domain
}

func compute(s *model.Snapshot) computed {
	hits := map[string][]hit{}
	add := func(asset string, h hit) {
		if h.points > 0 {
			hits[asset] = append(hits[asset], h)
		}
	}
	for _, f := range s.Findings {
		sev := canonicalSeverity(f.Severity)
		cat := categoryOf(f.Category)
		add(f.Asset, hit{cat: cat, sev: sev, points: sevPoints(sev, f.Category),
			text: f.Title, id: f.ID,
			evidence: []scoring.Evidence{scoring.NewEvidenceRef(f.ID, "finding", f.Category, defang.Text(f.Title))}})
	}
	// leak matches become findings in analyze; count them here only when the
	// snapshot has matches but no leak findings (e.g. report re-rendered from
	// an enriched snapshot by an older findings list).
	if s.Leaks != nil && !hasLeakFindings(s) {
		for _, m := range s.Leaks.Matches {
			asset := m.Asset
			if asset == "" {
				asset = s.Domain
			}
			add(asset, hit{cat: CatLeaks, sev: canonicalSeverity(m.Severity), points: LeakPoints(m),
				text: leakText(m), id: "leak:" + m.Provider,
				evidence: []scoring.Evidence{scoring.NewEvidenceRef("leak:"+m.Provider, "leak", m.Provider, defang.Text(m.Subject))}})
		}
	}
	if s.Lookalikes != nil {
		for _, c := range s.Lookalikes.Candidates {
			if !c.Registered || c.LikelyOwned {
				continue
			}
			p, sev := 0, ""
			switch strings.ToLower(strings.TrimSpace(c.Level)) {
			case "high":
				p, sev = 25, model.SevHigh
			case "medium":
				p, sev = 12, model.SevMedium
			case "low":
				p, sev = 3, model.SevLow
			}
			txt := "Registered lookalike domain " + defang.Domain(c.Domain)
			switch {
			case len(c.MX) > 0 && c.FreshCert:
				txt = "Active lookalike domain with MX record and fresh certificate: " + defang.Domain(c.Domain)
			case len(c.MX) > 0:
				txt = "Active lookalike domain with MX record detected: " + defang.Domain(c.Domain)
			case c.FreshCert:
				txt = "Lookalike domain with fresh certificate: " + defang.Domain(c.Domain)
			}
			add(s.Domain, hit{cat: CatLookalike, sev: sev, points: p, text: txt,
				id:       "lookalike:" + c.Domain,
				evidence: []scoring.Evidence{scoring.NewEvidence("lookalike", "domain", defang.Domain(c.Domain))}})
		}
	}

	assets := map[string]bool{}
	for _, a := range s.Assets {
		assets[a.Name] = true
	}
	for name := range hits {
		assets[name] = true
	}
	names := make([]string, 0, len(assets))
	for n := range assets {
		names = append(names, n)
	}
	sort.Strings(names)

	rep := &model.RiskReport{}
	assessments := make([]scoring.RiskAssessment, 0, len(names))
	for _, name := range names {
		ar, sa := scoreAsset(name, hits[name])
		rep.Assets = append(rep.Assets, ar)
		assessments = append(assessments, sa)
	}
	sort.SliceStable(rep.Assets, func(i, j int) bool {
		if rep.Assets[i].Score != rep.Assets[j].Score {
			return rep.Assets[i].Score > rep.Assets[j].Score
		}
		return rep.Assets[i].Asset < rep.Assets[j].Asset
	})
	// Keep the shared assessments in the same order as the legacy report.
	byName := make(map[string]scoring.RiskAssessment, len(assessments))
	for _, a := range assessments {
		byName[a.Subject.ID] = a
	}
	ordered := make([]scoring.RiskAssessment, 0, len(assessments))
	for _, ar := range rep.Assets {
		if a, ok := byName[ar.Asset]; ok {
			ordered = append(ordered, a)
		}
	}
	assessments = ordered
	overall(rep)
	if inc := coverage(s); len(inc) > 0 {
		rep.Incomplete = inc
		rep.Explanation = append([]string{"INCOMPLETE DATA - a low score here is not evidence of low risk: " + strings.Join(inc, "; ")}, rep.Explanation...)
	}
	return computed{report: rep, assessments: assessments, domain: domainAssessment(rep, assessments)}
}

// domainAssessment wraps the final domain-level numbers in the shared model.
// It never re-computes or changes the legacy score.
func domainAssessment(rep *model.RiskReport, assets []scoring.RiskAssessment) scoring.RiskAssessment {
	factors := make([]scoring.RiskFactor, 0, len(rep.Explanation))
	for i, line := range rep.Explanation {
		factors = append(factors, scoring.RiskFactor{
			Code: fmt.Sprintf("DOMAIN-EXPL-%02d", i), Category: "Domain", RawPoints: 0,
			Severity: scoring.SeverityInfo, Confidence: scoring.ConfidenceUnknown,
			Text: line, Explanation: line, Display: line,
		})
	}
	evidence := make([]scoring.Evidence, 0)
	for _, a := range assets {
		evidence = append(evidence, a.Evidence...)
	}
	conf, confScore := scoring.MergeConfidence(factors)
	return scoring.RiskAssessment{
		Subject:         scoring.Subject{Kind: "domain", ID: rep.TopAsset, Name: rep.TopAsset},
		Score:           rep.Overall,
		Normalized:      float64(rep.Overall) / 100,
		Level:           rep.Level,
		Severity:        scoring.ParseSeverity(rep.Level),
		Confidence:      conf,
		ConfidenceScore: confScore,
		Factors:         factors,
		Evidence:        scoring.MergeEvidence(evidence),
		Explanation:     strings.Join(rep.Explanation, "\n"),
		Limitations:     append([]string(nil), rep.Incomplete...),
		GeneratedAt:     time.Now().UTC(),
	}
}

func hasLeakFindings(s *model.Snapshot) bool {
	for _, f := range s.Findings {
		if canonicalCategory(f.Category) == "leaks" {
			return true
		}
	}
	return false
}

// LeakPoints is the raw weight of a leak match (shared with analyze).
func LeakPoints(m model.LeakMatch) int {
	switch canonicalSeverity(m.Severity) {
	case model.SevHigh:
		return 25
	case model.SevMedium:
		return 12
	case model.SevLow:
		return 4
	}
	return 0
}

func leakText(m model.LeakMatch) string { return defang.Text(m.Title) }

func levelRank(l string) int {
	switch l {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// atLeast raises level to floor when it is lower.
func atLeast(level, floor string) string {
	if levelRank(level) < levelRank(floor) {
		return floor
	}
	return level
}

func scoreAsset(name string, hs []hit) (model.AssetRisk, scoring.RiskAssessment) {
	ar := model.AssetRisk{Asset: name, Categories: map[string]int{}}
	engine := domainEngine()
	for _, h := range hs {
		if canonicalSeverity(h.sev) == model.SevHigh {
			ar.HasHigh = true
		}
		engine.Add(scoring.RiskFactor{
			Code:        fmt.Sprintf("DOMAIN-%s-%s", strings.ToUpper(h.cat), strings.ToUpper(h.sev)),
			Category:    h.cat,
			RawPoints:   h.points,
			Points:      h.points,
			Severity:    scoring.ParseSeverity(h.sev),
			Confidence:  confidenceFromSeverity(h.sev),
			Text:        h.text,
			Explanation: h.text,
			Evidence:    h.evidence,
		})
	}
	a := engine.Assessment()
	a.Subject = scoring.Subject{Kind: "asset", ID: name, Name: name}
	for i := range a.Factors {
		f := &a.Factors[i]
		if f.IsCap() {
			continue
		}
		f.Display = fmt.Sprintf("+%d [%s] %s: %s", f.Points, strings.ToUpper(string(f.Severity)), f.Category, f.Text)
	}

	ar.Reasons = make([]model.RiskReason, 0, len(a.Factors))
	texts := make([]string, 0, len(a.Factors))
	for _, f := range a.Factors {
		sev := string(f.Severity)
		if f.IsCap() {
			sev = "info"
		}
		line := f.Formatted()
		ar.Reasons = append(ar.Reasons, model.RiskReason{Category: f.Category, Severity: sev,
			Points: f.Points, Text: line})
		texts = append(texts, line)
	}
	for cat, total := range a.CategoryTotals {
		ar.Categories[cat] = total
	}
	ar.Score, ar.Level = a.Score, a.Level
	if ar.HasHigh {
		ar.Level = atLeast(ar.Level, "high")
		a.Level = ar.Level
		a.Severity = scoring.Raise(a.Severity, scoring.SeverityHigh)
	}
	a.Explanation = strings.Join(texts, "\n")
	return ar, a
}

// Penalty is the bounded, diminishing bonus for k additional high-risk assets:
// 5*log2(1+k), capped at MaxPenalty (k=1 -> 5, 3 -> 10, 7 -> 15, then flat).
func Penalty(k int) int {
	if k <= 0 {
		return 0
	}
	p := int(math.Round(5 * math.Log2(1+float64(k))))
	if p > MaxPenalty {
		p = MaxPenalty
	}
	return p
}

// coverage records why a snapshot may under-report: a score of 0 from a scan
// whose data sources all failed is "unknown", not "safe".
func coverage(s *model.Snapshot) []string {
	var out []string
	if n := len(s.Sources); n > 0 {
		failed, partial := 0, 0
		for _, r := range s.Sources {
			if r.Error != "" {
				failed++
			} else if r.Partial {
				partial++
			}
		}
		if partial > 0 {
			out = append(out, fmt.Sprintf("%d passive source(s) returned only partial data, so the host list may be incomplete", partial))
		}
		if failed == n {
			out = append(out, "every passive source failed, so the host list is limited to the root domain")
		} else if failed > 0 {
			out = append(out, fmt.Sprintf("%d of %d passive sources failed, so the host list may be incomplete", failed, n))
		}
	}
	if s.Apex.LookupErrors > 0 {
		out = append(out, fmt.Sprintf("%d root-domain DNS lookups failed; e-mail and name-server checks may be missing", s.Apex.LookupErrors))
	}
	return out
}

// isHighRisk: a score of 50+, or any High-severity finding. Counting the latter
// keeps breadth visible: 200 hosts that each carry one High finding never reach
// a numeric 50 individually, but are clearly worse than one.
func isHighRisk(a model.AssetRisk) bool { return a.Score >= HighRiskThreshold || a.HasHigh }

func overall(rep *model.RiskReport) {
	if len(rep.Assets) == 0 {
		rep.Level = "none"
		rep.Explanation = []string{"no assets"}
		return
	}
	top := rep.Assets[0]
	rep.TopAsset, rep.TopScore = top.Asset, top.Score
	for _, a := range rep.Assets {
		if isHighRisk(a) {
			rep.HighRisk++
		}
	}
	extra := rep.HighRisk
	if isHighRisk(top) {
		extra-- // the top asset itself is already the base score
	}
	rep.Penalty = Penalty(extra)
	rep.Overall = top.Score + rep.Penalty
	if rep.Overall > 100 {
		rep.Overall = 100
	}
	rep.Level = Level(rep.Overall)
	for _, a := range rep.Assets {
		if a.HasHigh && levelRank(rep.Level) < levelRank("high") {
			rep.Level = "high"
			rep.Explanation = append(rep.Explanation, fmt.Sprintf("Level raised to high because %s has a High-severity finding (numeric score %d)", a.Asset, rep.Overall))
			break
		}
	}
	rep.Explanation = append(rep.Explanation,
		fmt.Sprintf("Domain score %d = highest asset score %d (%s) + diminishing penalty %d for %d other high-risk asset(s)",
			rep.Overall, top.Score, top.Asset, rep.Penalty, extra))
	rep.Explanation = append(rep.Explanation,
		fmt.Sprintf("Per-category caps per asset: Leaks %d, Lookalikes %d, DNS/Auth %d, Exposure %d; repeated hits in a category count 70%% of the previous one",
			Caps[CatLeaks], Caps[CatLookalike], Caps[CatDNSAuth], Caps[CatExposure]))
}
