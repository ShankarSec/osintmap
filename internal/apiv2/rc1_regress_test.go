package apiv2

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// BUG-003 regression: provider errors must not echo operational detail such
// as local filesystem paths to the client.
func TestProviderErrorIsDisplaySafe(t *testing.T) {
	p := &fakeProvider{err: true, data: map[string][]Record{}}
	s := &Server{Provider: p}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/cases", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "boom") {
		t.Fatalf("provider error leaked: %s", body)
	}
	var env struct {
		Success   bool   `json:"success"`
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Success ||
		env.ErrorCode != "COLLECTION_FAILED" || env.Message != "collection unavailable" {
		t.Fatalf("bad error envelope: %+v %v", env, err)
	}
}

// BUG-004 regression: numeric fields must be sorted numerically, not by their
// string rendering, and non-finite bounds must not silently change the result.
func TestNumericSortAndNonFiniteBounds(t *testing.T) {
	p := &fakeProvider{data: map[string][]Record{"cases": {
		{"id": "a", "risk": 9},
		{"id": "b", "risk": 100},
		{"id": "c", "risk": 30},
	}}}
	s := &Server{Provider: p}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/cases?sort=risk&order=desc", nil))
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	rows, _ := resp.Data.([]any)
	if len(rows) != 3 || value(rows[0].(map[string]any), "id") != "b" || value(rows[2].(map[string]any), "id") != "a" {
		t.Fatalf("numeric desc sort failed: %v", rows)
	}

	for _, q := range []string{"?min_risk=NaN", "?min_risk=Inf", "?max_risk=NaN"} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/cases"+q, nil))
		var resp Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if got := len(resp.Data.([]any)); got != 3 {
			t.Errorf("%s changed result set: %d rows", q, got)
		}
	}
}

func TestSortUsesRequestedKeyOnly(t *testing.T) {
	p := &fakeProvider{data: map[string][]Record{"cases": {
		{"id": "a", "risk": 1, "score": 90},
		{"id": "b", "risk": 2, "score": 10},
	}}}
	q := Parse(httptest.NewRequest(http.MethodGet, "/api/v2/cases?sort=score&order=desc", nil))
	rows, _ := q.Apply(p.data["cases"])
	if value(rows[0], "id") != "a" {
		t.Fatalf("sort used a fallback field: %v", rows)
	}
}
