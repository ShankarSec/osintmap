// Package sources implements Phase 7: a local source registry, explainable
// reliability scoring, disagreement detection, and explicit failure
// classification. It never declares one provider "correct" and never converts
// a failed collection into a negative finding.
package sources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"osintmap/internal/model"
)

const RegistryVersion = 1

// SourceCategory groups providers by the kind of public data they expose.
type SourceCategory string

const (
	CategoryCertificateTransparency SourceCategory = "certificate-transparency"
	CategoryPassiveDNS              SourceCategory = "passive-dns"
	CategoryDNS                     SourceCategory = "dns"
	CategoryRDAP                    SourceCategory = "rdap"
	CategoryASN                     SourceCategory = "asn"
	CategoryLeak                    SourceCategory = "leak"
	CategoryProbe                   SourceCategory = "probe"
	CategorySnapshot                SourceCategory = "snapshot"
)

// Spec registers a provider. Only fields actually known to the caller should
// be set; unknown values remain empty rather than being guessed.
type Spec struct {
	ID               string
	Provider         string
	Category         SourceCategory
	DataType         string
	Endpoint         string
	CollectionMethod string
	RateLimit        string
	KnownLimitations []string
	DataFreshness    time.Duration
}

// Outcome is one observed collection result.
type Outcome struct {
	At         time.Time
	Status     string // ok | partial | failed | unavailable | rate-limited | skipped | not-attempted
	Records    int
	DurationMs int64
	Error      string
}

// SourceRecord is the full local history of one source.
type SourceRecord struct {
	Spec                Spec      `json:"spec"`
	LastSuccess         time.Time `json:"last_success,omitempty"`
	LastFailure         time.Time `json:"last_failure,omitempty"`
	TotalAttempts       int       `json:"total_attempts"`
	TotalSuccesses      int       `json:"total_successes"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastStatus          string    `json:"last_status"`
	Available           bool      `json:"available"`
	History             []Outcome `json:"history,omitempty"`
}

// Registry is a thread-safe, in-process source registry. Persistence is left
// to the caller (stored snapshots are the durable history in this project).
type Registry struct {
	mu      sync.RWMutex
	sources map[string]*SourceRecord
}

func NewRegistry() *Registry { return &Registry{sources: map[string]*SourceRecord{}} }

// Register adds or updates a provider definition without discarding history.
func (r *Registry) Register(spec Spec) error {
	if strings.TrimSpace(spec.ID) == "" {
		return errors.New("source ID is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.sources[spec.ID]; ok {
		existing.Spec = spec
		return nil
	}
	r.sources[spec.ID] = &SourceRecord{Spec: spec, LastStatus: "not-attempted"}
	return nil
}

// RecordOutcome appends one outcome and updates derived counters.
func (r *Registry) RecordOutcome(id string, o Outcome) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.sources[id]
	if !ok {
		return fmt.Errorf("unknown source %q", id)
	}
	if o.At.IsZero() {
		o.At = time.Now().UTC()
	}
	if len(rec.History) >= 500 {
		rec.History = rec.History[len(rec.History)-499:]
	}
	rec.History = append(rec.History, o)
	rec.TotalAttempts++
	rec.LastStatus = o.Status
	switch o.Status {
	case "ok":
		rec.TotalSuccesses++
		rec.LastSuccess = o.At
		rec.ConsecutiveFailures = 0
		rec.Available = true
	case "partial":
		// A partial response did produce data; it counts as a successful
		// collection attempt but is tracked separately for consistency.
		rec.TotalSuccesses++
		rec.LastSuccess = o.At
		rec.ConsecutiveFailures = 0
		rec.Available = true
	default:
		rec.LastFailure = o.At
		rec.ConsecutiveFailures++
		rec.Available = false
	}
	return nil
}

// Get returns a copy of one source record.
func (r *Registry) Get(id string) (SourceRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.sources[id]
	if !ok {
		return SourceRecord{}, false
	}
	return cloneRecord(*rec), true
}

// All returns every record in stable ID order.
func (r *Registry) All() []SourceRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.sources))
	for id := range r.sources {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]SourceRecord, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneRecord(*r.sources[id]))
	}
	return out
}

func cloneRecord(in SourceRecord) SourceRecord {
	out := in
	out.Spec.KnownLimitations = append([]string{}, in.Spec.KnownLimitations...)
	out.History = append([]Outcome{}, in.History...)
	return out
}

// ReliabilityWeights documents the scoring model (sum 1.0).
var ReliabilityWeights = map[string]float64{
	"historical success rate": 0.30,
	"response consistency":    0.20,
	"data freshness":          0.20,
	"data completeness":       0.15,
	"error frequency":         0.15,
}

// Factor is one explainable reliability component.
type Factor struct {
	Name         string  `json:"name"`
	Observed     string  `json:"observed"`
	Weight       float64 `json:"weight"`
	Contribution float64 `json:"contribution"`
	Explanation  string  `json:"explanation"`
}

// Reliability is an explainable reliability assessment for one source.
type Reliability struct {
	SourceID    string    `json:"source_id"`
	Provider    string    `json:"provider"`
	Score       float64   `json:"score"`
	Level       string    `json:"level"`
	Factors     []Factor  `json:"factors"`
	Limitations []string  `json:"limitations,omitempty"`
	Explanation string    `json:"explanation"`
	EvaluatedAt time.Time `json:"evaluated_at"`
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

func round2(v float64) float64 { return float64(int(clamp(v)*100+0.5)) / 100 }

// Evaluate computes reliability from recorded outcomes. A provider with no
// history gets score 0 and the level "unevaluated" — it is not assumed good or
// bad, and its absence of data is not a negative finding.
func (r *Registry) Evaluate(id string, now time.Time) (Reliability, bool) {
	r.mu.RLock()
	rec, ok := r.sources[id]
	if !ok {
		r.mu.RUnlock()
		return Reliability{}, false
	}
	copyRec := cloneRecord(*rec)
	r.mu.RUnlock()
	return evaluate(copyRec, now), true
}

// EvaluateAll returns assessments for all registered sources.
func (r *Registry) EvaluateAll(now time.Time) []Reliability {
	all := r.All()
	out := make([]Reliability, 0, len(all))
	for _, rec := range all {
		out = append(out, evaluate(rec, now))
	}
	return out
}

func evaluate(rec SourceRecord, now time.Time) Reliability {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res := Reliability{SourceID: rec.Spec.ID, Provider: rec.Spec.Provider,
		Limitations: append([]string{}, rec.Spec.KnownLimitations...), EvaluatedAt: now.UTC()}
	if rec.Spec.RateLimit != "" {
		res.Limitations = append(res.Limitations, "rate limit: "+rec.Spec.RateLimit)
	}
	var factors []Factor
	add := func(name, observed string, score float64, explanation string) {
		score = round2(score)
		w := ReliabilityWeights[name]
		factors = append(factors, Factor{Name: name, Observed: observed, Weight: w,
			Contribution: round2(score * w), Explanation: explanation})
	}

	successRate := 0.0
	if rec.TotalAttempts > 0 {
		successRate = float64(rec.TotalSuccesses) / float64(rec.TotalAttempts)
	}
	add("historical success rate", fmt.Sprintf("%d/%d", rec.TotalSuccesses, rec.TotalAttempts),
		successRate, "successful collections divided by all attempts (partial counts as success)")

	partials := 0
	for _, h := range rec.History {
		if h.Status == "partial" {
			partials++
		}
	}
	consistency := 1.0
	if len(rec.History) > 0 {
		consistency = 1 - float64(partials)/float64(len(rec.History))
	}
	add("response consistency", fmt.Sprintf("%d partial of %d outcomes", partials, len(rec.History)),
		consistency, "fewer partial responses means more consistent coverage")

	freshness := 0.0
	freshObs := "no successful collection recorded"
	if !rec.LastSuccess.IsZero() {
		age := now.Sub(rec.LastSuccess)
		freshObs = fmt.Sprintf("last success %s", rec.LastSuccess.Format(time.RFC3339))
		switch {
		case age < 0:
			freshness = 0.4
		case age <= 24*time.Hour:
			freshness = 1
		case age <= 7*24*time.Hour:
			freshness = 0.8
		case age <= 30*24*time.Hour:
			freshness = 0.5
		default:
			freshness = 0.2
		}
		if rec.Spec.DataFreshness > 0 && age > rec.Spec.DataFreshness {
			freshness *= 0.7
			res.Limitations = append(res.Limitations, "observation is older than the provider's stated freshness")
		}
	}
	add("data freshness", freshObs, freshness, "age of the last successful collection")

	completeness := 0.5
	compObs := "no records reported"
	for _, h := range rec.History {
		if h.Status == "ok" && h.Records > 0 {
			completeness, compObs = 1, fmt.Sprintf("last non-empty result had %d records", h.Records)
			break
		}
	}
	add("data completeness", compObs, completeness, "whether the provider ever returned usable records")

	errorRate := 0.0
	if rec.TotalAttempts > 0 {
		errorRate = float64(rec.ConsecutiveFailures) / float64(rec.TotalAttempts)
	}
	add("error frequency", fmt.Sprintf("%d consecutive failures of %d attempts", rec.ConsecutiveFailures, rec.TotalAttempts),
		1-errorRate, "consecutive failures reduce reliability; a single failure does not infer absence of data")

	total := 0.0
	for _, f := range factors {
		total += f.Contribution
	}
	res.Score = round2(total)
	res.Factors = factors
	if rec.TotalAttempts == 0 {
		// With no recorded attempts there is no evidence of reliability at
		// all. A nonzero score would fabricate confidence.
		res.Score = 0
	}
	switch {
	case rec.TotalAttempts == 0:
		res.Level = "unevaluated"
	case res.Score >= 0.8:
		res.Level = "high"
	case res.Score >= 0.55:
		res.Level = "medium"
	case res.Score >= 0.3:
		res.Level = "low"
	default:
		res.Level = "very-low"
	}
	res.Explanation = fmt.Sprintf("Reliability %.2f (%s) from %d weighted factors; %d attempt(s), %d success(es), %d consecutive failure(s). This is a collection-quality judgement, not a verdict on the provider's data.",
		res.Score, res.Level, len(factors), rec.TotalAttempts, rec.TotalSuccesses, rec.ConsecutiveFailures)
	return res
}

// Observation is one source's reported value for one field of one entity.
type Observation struct {
	Field       string
	Entity      string
	Source      string
	Value       string
	ObservedAt  time.Time
	CollectedAt time.Time
	EvidenceID  string
	Available   bool   // false = source failed; absence must not be a negative value
	Failure     string // reason the source did not report, when applicable
}

// DisagreementValue is one side of a disagreement with full provenance.
type DisagreementValue struct {
	Source      string    `json:"source"`
	Value       string    `json:"value"`
	ObservedAt  time.Time `json:"observed_at,omitempty"`
	CollectedAt time.Time `json:"collected_at,omitempty"`
	EvidenceID  string    `json:"evidence_id,omitempty"`
}

// Disagreement records conflicting source reports without adjudicating them.
type Disagreement struct {
	ID          string              `json:"id"`
	Field       string              `json:"field"`
	Entity      string              `json:"entity"`
	Values      []DisagreementValue `json:"values"`
	Sources     []string            `json:"sources"`
	Reasons     []string            `json:"potential_reasons,omitempty"`
	DetectedAt  time.Time           `json:"detected_at"`
	Confidence  string              `json:"confidence"`
	Resolution  string              `json:"resolution"`
	Explanation string              `json:"explanation"`
}

// Detect finds fields where distinct sources report different values. Failed
// or unavailable sources are excluded; they are not a "no value" report.
func Detect(observations []Observation, now time.Time) []Disagreement {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	type key struct{ field, entity string }
	groups := map[key][]Observation{}
	var order []key
	for _, o := range observations {
		if !o.Available || o.Field == "" || o.Entity == "" || o.Value == "" || o.Source == "" {
			continue
		}
		k := key{strings.ToLower(o.Field), strings.ToLower(o.Entity)}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], o)
	}
	var out []Disagreement
	for _, k := range order {
		seen := map[string]bool{}
		var values []DisagreementValue
		sources := map[string]bool{}
		for _, o := range groups[k] {
			vkey := strings.ToLower(o.Source) + "\x00" + o.Value
			if seen[vkey] {
				continue
			}
			seen[vkey] = true
			values = append(values, DisagreementValue{Source: o.Source, Value: o.Value,
				ObservedAt: o.ObservedAt, CollectedAt: o.CollectedAt, EvidenceID: o.EvidenceID})
			sources[o.Source] = true
		}
		distinct := map[string]bool{}
		for _, v := range values {
			distinct[v.Value] = true
		}
		if len(distinct) < 2 || len(sources) < 2 {
			continue
		}
		sort.Slice(values, func(i, j int) bool {
			if values[i].Source != values[j].Source {
				return values[i].Source < values[j].Source
			}
			return values[i].Value < values[j].Value
		})
		srcList := make([]string, 0, len(sources))
		for s := range sources {
			srcList = append(srcList, s)
		}
		sort.Strings(srcList)
		out = append(out, Disagreement{ID: fmt.Sprintf("D-%03d", len(out)+1),
			Field: k.field, Entity: k.entity, Values: values, Sources: srcList,
			Reasons:    []string{"different collection times", "provider cache or freshness differences", "different data sources or parsing"},
			DetectedAt: now.UTC(), Confidence: "low", Resolution: "unresolved",
			Explanation: "Sources disagree; neither is declared correct. Corroborate with additional passive evidence before acting."})
	}
	return out
}

// FailureClass distinguishes the reason a source produced no data.
type FailureClass string

const (
	FailureNoData       FailureClass = "no-data"
	FailureNoRecord     FailureClass = "no-record"
	FailureUnavailable  FailureClass = "provider-unavailable"
	FailureTimeout      FailureClass = "timeout"
	FailureRateLimited  FailureClass = "rate-limited"
	FailureInvalid      FailureClass = "invalid-response"
	FailureParse        FailureClass = "parsing-failure"
	FailureAuth         FailureClass = "authentication-required"
	FailureNotAttempted FailureClass = "not-attempted"
	FailureUnknown      FailureClass = "unknown-failure"
)

// Classification is a failure class plus the reason it was chosen.
type Classification struct {
	Class       FailureClass `json:"class"`
	Reason      string       `json:"reason"`
	MeansAbsent bool         `json:"means_absent"`
	Explanation string       `json:"explanation"`
}

// Classify inspects an error, HTTP status and optional response body. It is
// deliberately conservative: only an explicit no-record signal means the
// subject is absent. Every other class means "unknown", never "negative".
func Classify(err error, statusCode int, body []byte) Classification {
	if err == nil {
		if statusCode == 200 && len(strings.TrimSpace(string(body))) == 0 {
			return Classification{FailureNoData, "provider returned an empty successful response", false,
				"No data returned is not proof that no record exists; this is not a negative finding."}
		}
		return Classification{FailureNoData, "no error and no usable payload", false,
			"Absence of data is not a negative finding."}
	}
	msg := strings.ToLower(err.Error())
	classify := func(c FailureClass, reason string) Classification {
		explanation := "A failed collection is never a negative finding; absent data is unknown unless the provider explicitly reported no record."
		if c == FailureNoRecord {
			explanation = "The provider explicitly reported no matching record; other providers and times may differ, so corroborate before treating this as absence."
		}
		return Classification{Class: c, Reason: reason, MeansAbsent: c == FailureNoRecord,
			Explanation: explanation}
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "timed out"):
		return classify(FailureTimeout, "operation timed out")
	case strings.Contains(msg, "rate limit") || strings.Contains(msg, "429") || statusCode == 429:
		return classify(FailureRateLimited, "provider rate limited the request")
	case statusCode == 401 || statusCode == 403 || strings.Contains(msg, "unauthorized") ||
		strings.Contains(msg, "authentication") || strings.Contains(msg, "forbidden"):
		return classify(FailureAuth, "authentication or authorisation required")
	case strings.Contains(msg, "unmarshal") || strings.Contains(msg, "parse") ||
		strings.Contains(msg, "invalid character") || strings.Contains(msg, "unexpected data"):
		return classify(FailureParse, "response could not be parsed")
	case strings.Contains(msg, "not a json") || strings.Contains(msg, "incomplete or malformed") ||
		strings.Contains(msg, "truncated") || strings.Contains(msg, "unusable response"):
		return classify(FailureInvalid, "response was structurally invalid")
	case strings.Contains(msg, "nxdomain") || strings.Contains(msg, "no such record") ||
		strings.Contains(msg, "no record") || strings.Contains(msg, "not found") || statusCode == 404:
		return classify(FailureNoRecord, "provider explicitly reported no matching record")
	case strings.Contains(msg, "unavailable") || strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "service unavailable") || statusCode >= 500:
		return classify(FailureUnavailable, "provider could not be reached or returned a server error")
	case strings.Contains(msg, "not attempted") || strings.Contains(msg, "skipped"):
		return classify(FailureNotAttempted, "collection was never attempted")
	default:
		return classify(FailureUnknown, "unclassified collection failure: "+err.Error())
	}
}

// OutcomeFromSourceResult turns a stored snapshot source result into a
// registry outcome. It uses only recorded data; no status is inferred.
func OutcomeFromSourceResult(s model.SourceResult, at time.Time) Outcome {
	status := "ok"
	switch {
	case s.Error != "":
		status = "failed"
	case s.Partial:
		status = "partial"
	}
	return Outcome{At: at, Status: status, Records: s.Count,
		DurationMs: s.DurationMs, Error: s.Error}
}

// DefaultSpec supplies known limitations for built-in passive providers. The
// registry itself never contacts them; it only records outcomes.
func DefaultSpec(id string) (Spec, bool) {
	specs := map[string]Spec{
		"crtsh": {ID: "crtsh", Provider: "crt.sh", Category: CategoryCertificateTransparency,
			DataType: "certificate transparency", CollectionMethod: "public HTTPS query",
			RateLimit: "unofficial, best-effort", KnownLimitations: []string{
				"transient 404s under load", "certificate data is public but not exhaustive"}},
		"certspotter": {ID: "certspotter", Provider: "Cert Spotter", Category: CategoryCertificateTransparency,
			DataType: "certificate transparency", CollectionMethod: "public HTTPS API",
			RateLimit: "paginated, cursor-limited", KnownLimitations: []string{
				"page limit can make results partial", "free tier may rate limit"}},
		"otx": {ID: "otx", Provider: "AlienVault OTX", Category: CategoryPassiveDNS,
			DataType: "passive DNS", CollectionMethod: "public HTTPS API",
			KnownLimitations: []string{"passive DNS is historical and incomplete"}},
		"hackertarget": {ID: "hackertarget", Provider: "HackerTarget", Category: CategoryPassiveDNS,
			DataType: "host search", CollectionMethod: "public HTTPS API",
			RateLimit:        "approximately 50 requests/day on the free tier",
			KnownLimitations: []string{"plain-text error pages returned with HTTP 200"}},
		"rdap": {ID: "rdap", Provider: "RDAP", Category: CategoryRDAP,
			DataType: "registration data", CollectionMethod: "public RDAP query",
			KnownLimitations: []string{"availability and fields vary by registry"}},
		"dns": {ID: "dns", Provider: "DNS resolver", Category: CategoryDNS,
			DataType: "DNS records", CollectionMethod: "public DNS query",
			KnownLimitations: []string{"point-in-time; resolvers may rewrite NXDOMAIN"}},
	}
	spec, ok := specs[id]
	return spec, ok
}

// RenderTXT renders registry reliability and disagreements as deterministic
// plain text suitable for reports and CLI output.
func RenderTXT(records []SourceRecord, reliabilities []Reliability, disagreements []Disagreement) string {
	counts := Counts(records)
	var b strings.Builder
	b.WriteString("SOURCE RELIABILITY\n")
	for _, r := range reliabilities {
		n := counts[r.SourceID]
		fmt.Fprintf(&b, "  %s (%s): %.2f [%s] attempts=%d successes=%d failures=%d\n",
			r.SourceID, r.Provider, r.Score, r.Level, n[0], n[1], n[2])
		for _, f := range r.Factors {
			fmt.Fprintf(&b, "    %-26s %s  %.2fx%.2f=%.2f\n", f.Name, f.Observed, f.Value(), f.Weight, f.Contribution)
		}
		for _, lim := range r.Limitations {
			fmt.Fprintf(&b, "    limitation: %s\n", lim)
		}
	}
	if len(disagreements) > 0 {
		b.WriteString("SOURCE DISAGREEMENTS\n")
		for _, d := range disagreements {
			fmt.Fprintf(&b, "  %s %s/%s: %d conflicting values (resolution=%s)\n", d.ID, d.Field, d.Entity, len(d.Values), d.Resolution)
			for _, v := range d.Values {
				fmt.Fprintf(&b, "    %s: %s (evidence %s)\n", v.Source, v.Value, v.EvidenceID)
			}
		}
	}
	return b.String()
}

// Value returns the raw input score for a factor (contribution / weight).
func (f Factor) Value() float64 {
	if f.Weight <= 0 {
		return 0
	}
	return round2(f.Contribution / f.Weight)
}

// Counts returns aggregate attempt/success counts by source ID for rendering.
func Counts(records []SourceRecord) map[string][3]int {
	out := map[string][3]int{}
	for _, rec := range records {
		out[rec.Spec.ID] = [3]int{rec.TotalAttempts, rec.TotalSuccesses, rec.ConsecutiveFailures}
	}
	return out
}
