package apiv2

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func encodeJSON(w http.ResponseWriter, v any) error {
	return json.NewEncoder(w).Encode(v)
}

// Record is one versioned API row. Values are JSON-serialisable scalars or
// nested maps/slices derived from existing OSINTMAP models.
type Record map[string]any

// Query is the common v2 query contract: pagination, filtering, sorting,
// search, time range, risk range, case and campaign scoping.
type Query struct {
	Page       int
	PerPage    int
	Sort       string
	Order      string
	Search     string
	From       string
	To         string
	MinRisk    *float64
	MaxRisk    *float64
	CaseID     string
	CampaignID string
	Filters    map[string]string
}

// Parse reads a Query from an HTTP request with safe defaults and hard bounds.
func Parse(r *http.Request) Query {
	v := r.URL.Query()
	q := Query{
		Page: 1, PerPage: 25, Sort: "id", Order: "asc",
		Search: strings.TrimSpace(v.Get("q")),
		From:   strings.TrimSpace(v.Get("from")), To: strings.TrimSpace(v.Get("to")),
		CaseID:     strings.TrimSpace(v.Get("case_id")),
		CampaignID: strings.TrimSpace(v.Get("campaign_id")),
		Filters:    map[string]string{},
	}
	if n, err := strconv.Atoi(v.Get("page")); err == nil && n > 0 && n <= 1_000_000 {
		q.Page = n
	}
	if n, err := strconv.Atoi(v.Get("per_page")); err == nil && n > 0 {
		if n > 200 {
			n = 200
		}
		q.PerPage = n
	}
	if s := strings.TrimSpace(v.Get("sort")); s != "" {
		q.Sort = s
	}
	if strings.EqualFold(v.Get("order"), "desc") {
		q.Order = "desc"
	}
	// BUG-004: ParseFloat accepts NaN and ±Inf. A NaN bound makes every
	// comparison false (all rows pass); +Inf makes every row fail. Treat
	// non-finite bounds as absent so a malformed query cannot silently change
	// the result set.
	if n, err := strconv.ParseFloat(v.Get("min_risk"), 64); err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
		q.MinRisk = &n
	}
	if n, err := strconv.ParseFloat(v.Get("max_risk"), 64); err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
		q.MaxRisk = &n
	}
	// Time bounds are RFC3339 timestamps in records; a bare calendar date is
	// also accepted because it is a valid prefix of those timestamps. An
	// unparseable bound is ignored rather than compared as an arbitrary string.
	validTimeBound := func(s string) bool {
		if _, err := time.Parse(time.RFC3339, s); err == nil {
			return true
		}
		_, err := time.Parse("2006-01-02", s)
		return err == nil
	}
	if q.From != "" && !validTimeBound(q.From) {
		q.From = ""
	}
	if q.To != "" && !validTimeBound(q.To) {
		q.To = ""
	}
	for key, vals := range v {
		if strings.HasPrefix(key, "filter.") && len(vals) > 0 {
			q.Filters[strings.TrimPrefix(key, "filter.")] = vals[0]
		}
	}
	return q
}

func value(rec Record, keys ...string) string {
	for _, k := range keys {
		if v, ok := rec[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
	}
	return ""
}

// numberFor is like number but restricts the lookup to one key. Sorting must
// not use a fallback field when the requested sort key is absent (e.g. asking
// to sort by "score" on a row that only has "risk").
func numberFor(rec Record, key string) (float64, bool) {
	if rec == nil {
		return 0, false
	}
	switch n := rec[key].(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func number(rec Record, keys ...string) (float64, bool) {
	for _, k := range keys {
		if v, ok := rec[k]; ok {
			switch n := v.(type) {
			case float64:
				return n, true
			case int:
				return float64(n), true
			case int64:
				return float64(n), true
			}
		}
	}
	return 0, false
}

// Matches reports whether one record satisfies all query predicates.
func (q Query) Matches(rec Record) bool {
	if q.Search != "" {
		blob := strings.ToLower(fmt.Sprint(rec))
		if !strings.Contains(blob, strings.ToLower(q.Search)) {
			return false
		}
	}
	if q.CaseID != "" && !strings.EqualFold(value(rec, "case_id", "case"), q.CaseID) {
		return false
	}
	if q.CampaignID != "" && !strings.EqualFold(value(rec, "campaign_id", "campaign"), q.CampaignID) {
		return false
	}
	t := value(rec, "time", "timestamp", "date", "analyzed_at")
	if q.From != "" && t != "" && t < q.From {
		return false
	}
	if q.To != "" && t != "" && t > q.To {
		return false
	}
	if n, ok := number(rec, "risk", "score", "risk_score"); ok {
		if q.MinRisk != nil && n < *q.MinRisk {
			return false
		}
		if q.MaxRisk != nil && n > *q.MaxRisk {
			return false
		}
	}
	for k, want := range q.Filters {
		if !strings.EqualFold(value(rec, k), want) {
			return false
		}
	}
	return true
}

// Apply filters, sorts and paginates records. It never mutates the input.
func (q Query) Apply(records []Record) ([]Record, Meta) {
	var matched []Record
	for _, rec := range records {
		if q.Matches(rec) {
			matched = append(matched, rec)
		}
	}
	sort.SliceStable(matched, func(i, j int) bool {
		// BUG-005: comparing numeric fields with fmt.Sprint is lexical, so
		// risk 100 sorts before 9. Use numeric comparison when both rows hold
		// a number for the requested key, string comparison otherwise.
		if an, aok := numberFor(matched[i], q.Sort); aok {
			if bn, bok := numberFor(matched[j], q.Sort); bok {
				if an == bn {
					return false
				}
				if q.Order == "desc" {
					return an > bn
				}
				return an < bn
			}
		}
		a, b := value(matched[i], q.Sort), value(matched[j], q.Sort)
		if q.Order == "desc" {
			return a > b
		}
		return a < b
	})
	total := len(matched)
	pages := 0
	if q.PerPage > 0 {
		pages = (total + q.PerPage - 1) / q.PerPage
	}
	start := (q.Page - 1) * q.PerPage
	if start > total {
		start = total
	}
	end := start + q.PerPage
	if end > total {
		end = total
	}
	meta := Meta{
		Version: APIVersion, Page: q.Page, PerPage: q.PerPage,
		Total: total, Pages: pages, Filtered: q.Search != "" || q.CaseID != "" || q.CampaignID != "" || len(q.Filters) > 0,
	}
	if start == end {
		return []Record{}, meta
	}
	return matched[start:end], meta
}
