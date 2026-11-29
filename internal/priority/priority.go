// Package priority implements Phase 9: a transparent, explainable
// investigation prioritization engine. It never claims that a high priority
// means malicious activity, and analyst decisions never mutate scores.
package priority

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"osintmap/internal/fsutil"
	"osintmap/internal/scoring"
)

const PriorityVersion = 1

// Item is one candidate for investigation. All numeric inputs are in [0,1];
// out-of-range values are clamped and reported as limitations.
type Item struct {
	ID                string
	Target            string
	Entity            string
	Kind              string
	EvidenceStrength  float64
	SourceReliability float64
	Confidence        float64
	Freshness         float64
	Corroboration     float64
	Impact            float64
	Conflicts         int
	MissingInfo       int
	Cost              float64 // higher = more investigation effort
	Options           []string
}

// Factor is a single weighted priority input with a reason.
type Factor struct {
	Name         string  `json:"name"`
	Value        float64 `json:"value"`
	Weight       float64 `json:"weight"`
	Contribution float64 `json:"contribution"`
	Reason       string  `json:"reason"`
}

// Score is an explainable priority assessment for one item.
type Score struct {
	ID           string    `json:"id"`
	Target       string    `json:"target"`
	Entity       string    `json:"entity"`
	Value        float64   `json:"value"`
	Level        string    `json:"level"`
	Factors      []Factor  `json:"factors"`
	Reasoning    string    `json:"reasoning"`
	Uncertainty  string    `json:"uncertainty"`
	Limitations  []string  `json:"limitations,omitempty"`
	CalculatedAt time.Time `json:"calculated_at"`
}

// Weights documents the scoring model (sum 1.0). Penalty factors are stored
// as "1 - problem magnitude" so a higher value always means higher priority.
var Weights = map[string]float64{
	"evidence strength":    0.20,
	"source reliability":   0.15,
	"confidence":           0.10,
	"freshness":            0.10,
	"corroboration":        0.10,
	"potential impact":     0.15,
	"unresolved conflicts": 0.10,
	"missing information":  0.05,
	"investigation cost":   0.05,
}

// Options tune evaluation. Zero values use documented defaults.
type Options struct {
	Weights map[string]float64
	Now     func() time.Time
}

func clamp(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func safe(v float64) float64 { return clamp(v) }

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// Evaluate produces deterministic, explainable priority scores ordered
// highest first. Ties are broken by stable identifiers for reproducibility.
func Evaluate(items []Item, o Options) []Score {
	now := time.Now().UTC()
	if o.Now != nil {
		now = o.Now().UTC()
	}
	weights := Weights
	if len(o.Weights) > 0 {
		weights = o.Weights
	}
	out := make([]Score, 0, len(items))
	for _, it := range items {
		var limitations []string
		flag := func(name string, v float64) float64 {
			if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
				limitations = append(limitations, fmt.Sprintf("%s value %v is outside [0,1]; clamped", name, v))
			}
			return safe(v)
		}
		ev := flag("evidence strength", it.EvidenceStrength)
		rel := flag("source reliability", it.SourceReliability)
		conf := flag("confidence", it.Confidence)
		fresh := flag("freshness", it.Freshness)
		corr := flag("corroboration", it.Corroboration)
		impact := flag("potential impact", it.Impact)
		cost := flag("investigation cost", it.Cost)

		conflictValue := clamp(1.0)
		if it.Conflicts > 0 {
			conflictValue = clamp(1 - float64(it.Conflicts)/5)
		}
		missingValue := clamp(1.0)
		if it.MissingInfo > 0 {
			missingValue = clamp(1 - float64(it.MissingInfo)/5)
		}
		costValue := clamp(1 - cost)

		values := []struct {
			name, reason string
			value        float64
		}{
			{"evidence strength", "strength of the supporting evidence, 0..1", ev},
			{"source reliability", "historical reliability of the reporting sources", rel},
			{"confidence", "confidence of the underlying findings; not severity", conf},
			{"freshness", "age of the most recent observation", fresh},
			{"corroboration", "number of independent sources reporting the same thing", corr},
			{"potential impact", "analyst-stated impact if the lead is confirmed", impact},
			{"unresolved conflicts", fmt.Sprintf("%d unresolved conflict(s) reduce priority", it.Conflicts), round2(conflictValue)},
			{"missing information", fmt.Sprintf("%d missing information item(s) reduce priority", it.MissingInfo), round2(missingValue)},
			{"investigation cost", "higher collection effort lowers priority when other factors tie", round2(costValue)},
		}
		var factors []Factor
		total := 0.0
		for _, v := range values {
			fv := round2(v.value)
			w := weights[v.name]
			c := round2(fv * w)
			total += c
			factors = append(factors, Factor{Name: v.name, Value: fv, Weight: w,
				Contribution: c, Reason: v.reason})
		}
		score := Score{ID: it.ID, Target: it.Target, Entity: it.Entity,
			Value: round2(total), Factors: factors, CalculatedAt: now.UTC(),
			Limitations: limitations}
		switch {
		case score.Value >= 0.75:
			score.Level = "higher-priority"
		case score.Value >= 0.5:
			score.Level = "medium-priority"
		case score.Value >= 0.25:
			score.Level = "lower-priority"
		default:
			score.Level = "very-low-priority"
		}
		parts := make([]string, 0, len(factors))
		for _, f := range factors {
			parts = append(parts, fmt.Sprintf("%s %.2fx%.2f=%.2f", f.Name, f.Value, f.Weight, f.Contribution))
		}
		score.Reasoning = strings.Join(parts, "; ") + fmt.Sprintf("; total %.2f", score.Value)
		score.Uncertainty = "Priority is a relative, heuristic ranking of what to investigate next. It is not proof of malicious activity and does not establish any finding."
		out = append(out, score)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value > out[j].Value
		}
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Assessment returns the shared risk model for this priority score. The
// native 0..1 Value, factors, level and reasoning are preserved verbatim;
// Score is the canonical 0..100 projection of Value.
func (s Score) Assessment() *scoring.RiskAssessment {
	confidence := scoring.ConfidenceMedium
	for _, f := range s.Factors {
		if f.Name == "confidence" {
			switch {
			case f.Value >= 0.8:
				confidence = scoring.ConfidenceHigh
			case f.Value >= 0.45:
				confidence = scoring.ConfidenceMedium
			default:
				confidence = scoring.ConfidenceLow
			}
		}
	}
	severity := scoring.SeverityInfo
	switch s.Level {
	case "higher-priority":
		severity = scoring.SeverityHigh
	case "medium-priority":
		severity = scoring.SeverityMedium
	case "lower-priority":
		severity = scoring.SeverityLow
	}
	evidence := []scoring.Evidence{scoring.NewEvidence("item", s.Target, s.Entity)}
	factors := make([]scoring.RiskFactor, 0, len(s.Factors))
	for _, f := range s.Factors {
		pts := int(math.Round(f.Contribution * 100))
		factors = append(factors, scoring.RiskFactor{
			Code:        "PRIORITY-" + strings.ToUpper(strings.ReplaceAll(f.Name, " ", "_")),
			Category:    "Priority",
			RawPoints:   pts,
			Points:      pts,
			Effective:   f.Contribution,
			Severity:    severity,
			Confidence:  confidence,
			Text:        f.Reason,
			Explanation: f.Reason,
			Evidence:    evidence,
		})
	}
	conf, confScore := scoring.MergeConfidence(factors)
	return &scoring.RiskAssessment{
		Subject:         scoring.Subject{Kind: "priority", ID: s.ID, Name: s.Entity},
		Score:           int(math.Round(s.Value * 100)),
		Normalized:      s.Value,
		Level:           s.Level,
		Severity:        severity,
		Confidence:      conf,
		ConfidenceScore: confScore,
		Factors:         factors,
		Evidence:        evidence,
		Explanation:     s.Reasoning,
		Limitations:     append([]string(nil), s.Limitations...),
		GeneratedAt:     s.CalculatedAt,
	}
}

// RecommendationType identifies a passive, safe next step.
type RecommendationType string

const (
	RecommendVerifyRelationship RecommendationType = "verify-relationship"
	RecommendCollectDNS         RecommendationType = "collect-public-dns"
	RecommendCompareHistory     RecommendationType = "compare-history"
	RecommendVerifyRDAP         RecommendationType = "verify-rdap"
	RecommendUncorroborated     RecommendationType = "review-uncorroborated"
	RecommendStaleEvidence      RecommendationType = "review-stale-evidence"
	RecommendSourceFailure      RecommendationType = "validate-source-failure"
	RecommendCertificate        RecommendationType = "examine-certificate-relationship"
)

// Recommendation is a passive, explainable next step.
type Recommendation struct {
	ID            string             `json:"id"`
	Type          RecommendationType `json:"type"`
	Target        string             `json:"target"`
	Entity        string             `json:"entity"`
	Title         string             `json:"title"`
	Detail        string             `json:"detail"`
	Rationale     string             `json:"rationale"`
	PassiveAction string             `json:"passive_action"`
	Priority      float64            `json:"priority"`
	GeneratedAt   time.Time          `json:"generated_at"`
}

// Recommend derives passive next steps from the scored items. Every action is
// a public, read-only lookup or a review of already collected data.
func Recommend(scores []Score, items []Item, now time.Time) []Recommendation {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	byID := map[string]Item{}
	for _, it := range items {
		byID[it.ID] = it
	}
	var out []Recommendation
	add := func(s Score, typ RecommendationType, title, detail, rationale, action string) {
		out = append(out, Recommendation{ID: fmt.Sprintf("REC-%03d", len(out)+1),
			Type: typ, Target: s.Target, Entity: s.Entity, Title: title, Detail: detail,
			Rationale: rationale, PassiveAction: action, Priority: s.Value, GeneratedAt: now.UTC()})
	}
	for _, s := range scores {
		it := byID[s.ID]
		switch {
		case it.MissingInfo > 0:
			add(s, RecommendCollectDNS, "Collect missing public DNS observation",
				fmt.Sprintf("%d information item(s) are missing for %s", it.MissingInfo, it.Entity),
				"Missing data is not a negative result; a passive lookup may fill the gap.",
				"Query public DNS records for the target and add the resulting observation with its own evidence.")
		case it.Conflicts > 0:
			typ := RecommendVerifyRDAP
			if strings.Contains(strings.ToLower(it.Kind), "relationship") {
				typ = RecommendVerifyRelationship
			}
			add(s, typ, "Verify conflicting source data",
				fmt.Sprintf("%d unresolved conflict(s) affect %s", it.Conflicts, it.Entity),
				"Sources disagree and neither is automatically correct.",
				"Repeat the public registration or relationship lookup and record a new, separately timestamped observation.")
		case s.Value > 0 && it.Freshness < 0.4:
			add(s, RecommendStaleEvidence, "Review stale evidence",
				fmt.Sprintf("evidence for %s has low freshness", it.Entity),
				"Old observations may no longer describe current infrastructure.",
				"Re-run an offline comparison against an existing stored snapshot; collect fresh data only if in scope.")
		case it.SourceReliability < 0.4:
			add(s, RecommendSourceFailure, "Validate a source failure",
				"the reporting source has low recorded reliability",
				"A failed or unreliable source must not become a false negative.",
				"Review recorded source status and, if permitted, repeat the public query; otherwise leave status unknown.")
		case it.Corroboration < 0.4:
			add(s, RecommendUncorroborated, "Review an uncorroborated finding",
				fmt.Sprintf("only weak independent corroboration exists for %s", it.Entity),
				"A single source is not independent confirmation.",
				"Look for an existing second public source in stored evidence before drawing a conclusion.")
		case strings.Contains(strings.ToLower(it.Kind), "certificate"):
			add(s, RecommendCertificate, "Examine a certificate relationship",
				fmt.Sprintf("certificate relationship on %s", it.Entity),
				"Certificate reuse is an association, not proof of ownership.",
				"Review the stored transparency-log observation and note the common-issuer caveat.")
		default:
			add(s, RecommendCompareHistory, "Compare historical observations",
				fmt.Sprintf("review existing timeline for %s", it.Entity),
				"Historical comparison can add context without new collection.",
				"Use the stored snapshots to compare observations, preserving failure-aware semantics.")
		}
	}
	return out
}

// Decision is an analyst action on a recommendation. It changes no score.
type Decision struct {
	RecommendationID string    `json:"recommendation_id"`
	Status           string    `json:"status"` // accepted | dismissed | completed
	Note             string    `json:"note,omitempty"`
	DismissReason    string    `json:"dismiss_reason,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// ValidDecisionStatus lists the statuses an analyst may set.
var ValidDecisionStatus = []string{"accepted", "dismissed", "completed"}

// DecisionStore persists analyst decisions under a local directory.
type DecisionStore struct{ Dir string }

func (d DecisionStore) path() string { return filepath.Join(d.Dir, "decisions.json") }

// Apply records or replaces one decision using an atomic write.
func (d DecisionStore) Apply(dec Decision) error {
	valid := false
	for _, s := range ValidDecisionStatus {
		if dec.Status == s {
			valid = true
		}
	}
	if !valid {
		return fmt.Errorf("invalid decision status %q", dec.Status)
	}
	if strings.TrimSpace(dec.RecommendationID) == "" {
		return errors.New("recommendation ID is required")
	}
	if dec.Status == "dismissed" && strings.TrimSpace(dec.DismissReason) == "" {
		return errors.New("a dismissed recommendation requires a reason")
	}
	if len(dec.Note) > 1<<20 || len(dec.DismissReason) > 1<<20 {
		return errors.New("decision text too long")
	}
	all, err := d.List()
	if err != nil {
		return err
	}
	dec.UpdatedAt = time.Now().UTC()
	replaced := false
	for i := range all {
		if all[i].RecommendationID == dec.RecommendationID {
			all[i] = dec
			replaced = true
		}
	}
	if !replaced {
		all = append(all, dec)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].RecommendationID < all[j].RecommendationID })
	return d.write(all)
}

func (d DecisionStore) write(all []Decision) error {
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(d.Dir, fsutil.DirMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.Dir, ".dec-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, fsutil.FileMode); err != nil {
		return err
	}
	return os.Rename(name, d.path())
}

// List returns all recorded decisions, or an empty slice if none exist.
func (d DecisionStore) List() ([]Decision, error) {
	b, err := os.ReadFile(d.path())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var all []Decision
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("corrupt decision store: %w", err)
	}
	return all, nil
}

// AnnotatedRecommendation pairs a recommendation with an analyst decision.
// The recommendation's priority is copied verbatim; analyst actions never
// alter investigation results.
type AnnotatedRecommendation struct {
	Recommendation Recommendation `json:"recommendation"`
	Decision       *Decision      `json:"decision,omitempty"`
}

// ApplyDecisions annotates recommendations without changing scores.
func ApplyDecisions(recs []Recommendation, decisions []Decision) []AnnotatedRecommendation {
	byID := map[string]Decision{}
	for _, d := range decisions {
		byID[d.RecommendationID] = d
	}
	out := make([]AnnotatedRecommendation, 0, len(recs))
	for _, r := range recs {
		a := AnnotatedRecommendation{Recommendation: r}
		if d, ok := byID[r.ID]; ok {
			cp := d
			a.Decision = &cp
		}
		out = append(out, a)
	}
	return out
}
