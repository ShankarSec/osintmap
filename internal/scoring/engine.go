package scoring

import (
	"math"
	"sort"
	"time"
)

// SortMode controls how factors are ordered inside a category.
type SortMode int

const (
	// SortNone keeps insertion order (look-alike notes).
	SortNone SortMode = iota
	// SortPoints is a stable descending sort by effective points (e-mail).
	SortPoints
	// SortRaw sorts by raw points descending, ties by text (domain risk).
	SortRaw
)

// CodeCap marks the synthetic factor that records an applied category cap.
const CodeCap = "CAP"

// EngineConfig describes one scoring engine's bounds and ordering.
type EngineConfig struct {
	Name     string
	Order    []string       // category evaluation order
	Caps     map[string]int // category -> cap; 0/absent means uncapped
	MaxScore int            // overall bound; 0 means unbounded
	Decay    float64        // 0 means no decay; otherwise multiplier per hit
	Sort     SortMode
	Now      func() time.Time
}

// Engine accumulates RiskFactors and produces a RiskAssessment without
// changing any legacy numeric behaviour.
type Engine struct {
	cfg     EngineConfig
	factors []RiskFactor
}

func NewEngine(cfg EngineConfig) *Engine { return &Engine{cfg: cfg} }

// Add records one fired rule. RawPoints defaults to Points when not set.
func (e *Engine) Add(f RiskFactor) {
	if f.RawPoints == 0 {
		f.RawPoints = f.Points
	}
	if f.Severity == "" {
		f.Severity = SeverityInfo
	}
	if f.Confidence == "" {
		f.Confidence = ConfidenceUnknown
	}
	if f.Evidence == nil {
		f.Evidence = []Evidence{}
	}
	e.factors = append(e.factors, f)
}

// Reset clears accumulated factors so an Engine can be reused.
func (e *Engine) Reset() { e.factors = nil }

// Factors returns a copy of the accumulated factors.
func (e *Engine) Factors() []RiskFactor {
	return append([]RiskFactor(nil), e.factors...)
}

// Assessment applies decay, ordering, caps and bounds and returns the shared
// assessment model. Category totals are computed from the unrounded decayed
// values, matching the original engines exactly.
func (e *Engine) Assessment() RiskAssessment {
	by := map[string][]RiskFactor{}
	for _, f := range e.factors {
		by[f.Category] = append(by[f.Category], f)
	}

	cats := make([]string, 0, len(by))
	seen := map[string]bool{}
	for _, c := range e.cfg.Order {
		if _, ok := by[c]; ok && !seen[c] {
			cats = append(cats, c)
			seen[c] = true
		}
	}
	rest := make([]string, 0)
	for c := range by {
		if !seen[c] {
			rest = append(rest, c)
		}
	}
	sort.Strings(rest)
	cats = append(cats, rest...)

	factors := make([]RiskFactor, 0, len(e.factors)+len(cats))
	allEvidence := make([]Evidence, 0)
	capsApplied := make([]Cap, 0)
	catTotals := map[string]int{}
	total := 0.0

	for _, cat := range cats {
		list := append([]RiskFactor(nil), by[cat]...)
		switch {
		case e.cfg.Decay > 0 && e.cfg.Decay < 1:
			sort.SliceStable(list, func(i, j int) bool {
				if list[i].RawPoints != list[j].RawPoints {
					return list[i].RawPoints > list[j].RawPoints
				}
				return list[i].Explanation < list[j].Explanation
			})
			w := 1.0
			for i := range list {
				eff := float64(list[i].RawPoints) * w
				list[i].Effective = eff
				list[i].Points = int(math.Round(eff))
				w *= e.cfg.Decay
			}
		case e.cfg.Sort == SortPoints:
			sort.SliceStable(list, func(i, j int) bool { return list[i].Points > list[j].Points })
			for i := range list {
				list[i].Effective = float64(list[i].Points)
			}
		case e.cfg.Sort == SortRaw:
			sort.SliceStable(list, func(i, j int) bool {
				if list[i].RawPoints != list[j].RawPoints {
					return list[i].RawPoints > list[j].RawPoints
				}
				return list[i].Explanation < list[j].Explanation
			})
			for i := range list {
				list[i].Effective = float64(list[i].Points)
			}
		default:
			for i := range list {
				list[i].Effective = float64(list[i].Points)
			}
		}

		raw := 0.0
		for _, f := range list {
			raw += f.Effective
			factors = append(factors, f)
			allEvidence = append(allEvidence, f.Evidence...)
		}
		got := int(math.Round(raw))
		if capValue := e.cfg.Caps[cat]; capValue > 0 && got > capValue {
			msg := capString(cat, capValue, got)
			factors = append(factors, RiskFactor{
				Code: CodeCap, Category: cat, RawPoints: got - capValue, Points: 0,
				Severity: SeverityInfo, Confidence: ConfidenceUnknown,
				Explanation: msg, Display: msg,
			})
			capsApplied = append(capsApplied, Cap{Category: cat, Limit: capValue, Raw: got})
			got = capValue
		}
		catTotals[cat] = got
		total += float64(got)
	}

	score := int(math.Round(total))
	if e.cfg.MaxScore > 0 && score > e.cfg.MaxScore {
		score = e.cfg.MaxScore
	}
	conf, confScore := MergeConfidence(factors)
	now := time.Now().UTC()
	if e.cfg.Now != nil {
		now = e.cfg.Now().UTC()
	}
	a := RiskAssessment{
		Score:           score,
		Normalized:      float64(score) / 100,
		Level:           string(SeverityForScore(score)),
		Severity:        SeverityForScore(score),
		Confidence:      conf,
		ConfidenceScore: confScore,
		Factors:         factors,
		Evidence:        MergeEvidence(allEvidence),
		CapsApplied:     capsApplied,
		CategoryTotals:  catTotals,
		GeneratedAt:     now,
	}
	a.Explanation = BuildExplanation(a)
	return a
}

func capString(cat string, limit, raw int) string {
	return "cap: " + cat + " limited to " + itoa(limit) + " points (would have been " + itoa(raw) + ")"
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	buf := [20]byte{}
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// CategoryTotal returns the capped contribution of one category from an
// assessment, excluding any cap marker factor.
func CategoryTotal(a RiskAssessment, category string) int {
	total := 0
	for _, f := range a.Factors {
		if f.Category == category && !f.IsCap() {
			total += f.Points
		}
	}
	for _, c := range a.CapsApplied {
		if c.Category == category {
			return c.Limit
		}
	}
	return total
}
