package apiv2

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type fakeProvider struct {
	mu   sync.Mutex
	data map[string][]Record
	err  bool
}

func (f *fakeProvider) Collection(name string) ([]Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err {
		return nil, errors.New("boom")
	}
	return append([]Record(nil), f.data[name]...), nil
}

func sampleProvider() *fakeProvider {
	return &fakeProvider{data: map[string][]Record{
		"cases": {
			{"id": "C-1", "case_id": "CASE-1", "risk": 75, "time": "2026-11-01T10:00:00Z", "title": "phish"},
			{"id": "C-2", "case_id": "CASE-2", "risk": 20, "time": "2026-11-02T10:00:00Z", "title": "clean"},
		},
		"campaigns": {{"id": "CMP-1", "campaign_id": "CMP-1", "risk": 90, "time": "2026-11-01T11:00:00Z"}},
	}}
}

func TestEndpointsAndVersioning(t *testing.T) {
	s := &Server{Provider: sampleProvider()}
	h := s.Handler()
	for _, e := range Endpoints {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/"+e, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", e, rec.Code, rec.Body.String())
		}
		if rec.Header().Get(VersionHeader) != APIVersion {
			t.Fatalf("%s missing version header", e)
		}
		var resp Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.Success || resp.Meta.Version != APIVersion {
			t.Fatalf("bad envelope for %s: %+v %v", e, resp, err)
		}
	}
}

func TestQueryFeatures(t *testing.T) {
	s := &Server{Provider: sampleProvider()}
	cases := []struct {
		url  string
		want int
	}{
		{"/api/v2/cases", 2},
		{"/api/v2/cases?page=2&per_page=1", 1},
		{"/api/v2/cases?per_page=1&sort=risk&order=desc", 1},
		{"/api/v2/cases?min_risk=50", 1},
		{"/api/v2/cases?max_risk=50", 1},
		{"/api/v2/cases?case_id=CASE-1", 1},
		{"/api/v2/cases?from=2026-11-02", 1},
		{"/api/v2/cases?q=phish", 1},
		{"/api/v2/cases?filter.title=clean", 1},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
		var resp Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		rows, _ := resp.Data.([]any)
		if len(rows) != tc.want {
			t.Errorf("%s: got %d want %d", tc.url, len(rows), tc.want)
		}
	}
}

func TestSortingAndBounds(t *testing.T) {
	q := Parse(httptest.NewRequest(http.MethodGet, "/api/v2/cases?per_page=5000&sort=risk&order=desc", nil))
	if q.PerPage != 200 {
		t.Fatalf("per_page not clamped: %d", q.PerPage)
	}
	rows, meta := q.Apply(sampleProvider().data["cases"])
	if len(rows) != 2 || meta.Total != 2 || meta.Pages != 1 {
		t.Fatalf("bad pagination: %d %+v", len(rows), meta)
	}
	if value(rows[0], "id") != "C-1" {
		t.Fatal("descending sort failed")
	}
}

func TestReadOnlyAndErrors(t *testing.T) {
	s := &Server{Provider: sampleProvider()}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v2/cases", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatal("v2 accepted a mutation")
	}
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatal("unknown endpoint accepted")
	}
	bad := &Server{Provider: &fakeProvider{err: true}}
	rec = httptest.NewRecorder()
	bad.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/cases", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatal("provider error not surfaced")
	}
}

func TestOpenAPIAndSchemas(t *testing.T) {
	spec := OpenAPISpec()
	paths, ok := spec["paths"].(map[string]any)
	if !ok || len(paths) < len(Endpoints) {
		t.Fatal("incomplete OpenAPI paths")
	}
	for _, e := range Endpoints {
		if _, ok := paths["/api/v2/"+e]; !ok {
			t.Fatalf("missing OpenAPI path for %s", e)
		}
	}
	components := spec["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	for _, name := range []string{"Record", "Response", "Meta", "Error", "Query"} {
		if _, ok := schemas[name]; !ok {
			t.Fatalf("missing schema %s", name)
		}
	}
	html := SwaggerHTML()
	if strings.Contains(html, "http://") || strings.Contains(html, "innerHTML") {
		t.Fatal("swagger page is not self-contained/safe")
	}
}

func TestConcurrentRequests(t *testing.T) {
	s := &Server{Provider: sampleProvider()}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/cases?per_page=1", nil))
			if rec.Code != http.StatusOK {
				t.Error("bad status")
			}
		}()
	}
	wg.Wait()
}

func BenchmarkQueryApply(b *testing.B) {
	var rows []Record
	for i := 0; i < 1000; i++ {
		rows = append(rows, Record{"id": string(rune(i)), "risk": i % 100})
	}
	q := Parse(httptest.NewRequest(http.MethodGet, "/api/v2/cases?min_risk=50&sort=risk&order=desc", nil))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.Apply(rows)
	}
}
