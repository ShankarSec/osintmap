package web

import (
	"net/http"
	"osintmap/internal/coverage"
	"osintmap/internal/defang"
	"osintmap/internal/evidence"
	"osintmap/internal/presentation"
	"osintmap/internal/relation"
	"osintmap/internal/sources"
	"osintmap/internal/store"
	"sort"
	"strconv"
	"time"
)

// These endpoints expose data that already exists in a stored snapshot. No new
// collection is performed, and all responses pass through the same guard,
// domain normalisation and defanging rules as the original UI.

func defangSummary(v *presentation.Summary) {
	v.Executive.Narrative = defang.Text(v.Executive.Narrative)
	v.Executive.Heading = defang.Text(v.Executive.Heading)
	v.Executive.IntegrityStatus = defang.Text(v.Executive.IntegrityStatus)
	v.FinalAssessment = defang.Text(v.FinalAssessment)
	for i := range v.Findings {
		f := &v.Findings[i]
		f.Title = defang.Text(f.Title)
		f.Asset = defang.Domain(f.Asset)
	}
	for i := range v.Conflicts {
		c := &v.Conflicts[i]
		c.Why = defang.Text(c.Why)
		for j := range c.Values {
			c.Values[j] = defang.Text(c.Values[j])
		}
	}
	for i := range v.Timeline {
		v.Timeline[i].Detail = defang.Text(v.Timeline[i].Detail)
	}
	for i := range v.Recommendations {
		r := &v.Recommendations[i]
		r.Title = defang.Text(r.Title)
		r.Action = defang.Text(r.Action)
	}
	for i := range v.Relationships {
		r := &v.Relationships[i]
		r.Source = defang.Text(r.Source)
		r.Destination = defang.Text(r.Destination)
	}
	for i := range v.Sources {
		v.Sources[i].Limitation = defang.Text(v.Sources[i].Limitation)
	}
}

// summaryFor loads the selected scan and builds a shared presentation view.
func (s *Server) summaryFor(r *http.Request) (presentation.Summary, store.Entry, error) {
	snap, _, e, err := s.load(r, "id")
	if err != nil {
		return presentation.Summary{}, store.Entry{}, err
	}
	inv := relation.Build(snap, relation.Options{MaxNodes: 200, Now: func() time.Time { return time.Now().UTC() }})
	investigation := relation.BuildInvestigation(inv, "domain:"+snap.Domain,
		relation.ExploreOptions{Start: "domain:" + snap.Domain, MaxHops: 3, MaxPaths: 80},
		relation.RankOptions{Now: func() time.Time { return time.Now().UTC() }})
	view := presentation.Build(snap, presentation.Input{
		Generated: time.Now().UTC(), ReportID: e.ID, Kind: "scan",
		Investigation: &investigation,
		Provenance:    evidence.FromSnapshot(snap),
	})
	defangSummary(&view)
	return view, e, nil
}

func (s *Server) apiOverview(w http.ResponseWriter, r *http.Request) {
	view, e, err := s.summaryFor(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	writeJSON(w, map[string]any{"scan": e.ID, "summary": view})
}

type evidenceRow struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Source    string `json:"source"`
	Target    string `json:"target"`
	Fetched   string `json:"fetched"`
	Status    string `json:"status"`
	SHA256    string `json:"sha256"`
	Class     string `json:"class"`
	Integrity bool   `json:"integrity"`
	Parents   string `json:"parents"`
}

func (s *Server) apiEvidence(w http.ResponseWriter, r *http.Request) {
	snap, _, _, err := s.load(r, "id")
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	prov := evidence.FromSnapshot(snap)
	lin := evidence.BuildLineage(prov)
	parents := map[string][]string{}
	for _, edge := range lin.Edges {
		parents[edge.Child] = append(parents[edge.Child], edge.Parent)
	}
	byID := map[string]evidence.Provenance{}
	for _, p := range prov {
		byID[p.ID] = p
	}
	rows := make([]evidenceRow, 0, len(prov))
	for _, p := range prov {
		rows = append(rows, evidenceRow{
			ID: p.ID, Kind: p.Category, Source: defang.Text(p.SourceName),
			Target: defang.Text(p.OriginalValue), Fetched: p.CollectedAt.UTC().Format(time.RFC3339),
			Status: string(p.Status), SHA256: p.ContentHash, Class: string(p.Class),
			Integrity: p.VerifyIntegrity(), Parents: joinSorted(parents[p.ID]),
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	writeJSON(w, map[string]any{"evidence": rows, "lineage": lin, "total": len(rows)})
}

func joinSorted(in []string) string {
	sort.Strings(in)
	out := ""
	for i, v := range in {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}

func (s *Server) apiSources(w http.ResponseWriter, r *http.Request) {
	snap, _, _, err := s.load(r, "id")
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	reg := sources.NewRegistry()
	for _, src := range snap.Sources {
		spec, ok := sources.DefaultSpec(src.Name)
		if !ok {
			spec = sources.Spec{ID: src.Name, Provider: src.Name, Category: sources.CategorySnapshot}
		}
		_ = reg.Register(spec)
		_ = reg.RecordOutcome(src.Name, sources.OutcomeFromSourceResult(src, snap.StartedAt))
	}
	reliability := reg.EvaluateAll(time.Now().UTC())
	observations := make([]sources.Observation, 0, len(snap.Sources))
	for _, src := range snap.Sources {
		observations = append(observations, sources.Observation{
			Field: "collection:records", Entity: snap.Domain, Source: src.Name,
			Value: strconv.Itoa(src.Count), Available: src.Error == "", Failure: src.Error,
			CollectedAt: snap.StartedAt,
		})
	}
	writeJSON(w, map[string]any{
		"reliability": reliability,
		"conflicts":   sources.Detect(observations, time.Now().UTC()),
		"failures":    snap.Sources,
	})
}

func (s *Server) apiTimeline(w http.ResponseWriter, r *http.Request) {
	view, _, err := s.summaryFor(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	writeJSON(w, map[string]any{"events": view.Timeline})
}

func (s *Server) apiCoverage(w http.ResponseWriter, r *http.Request) {
	snap, _, e, err := s.load(r, "id")
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	rels := relation.Build(snap, relation.Options{MaxNodes: 200})
	exp := relation.Explore(rels, relation.ExploreOptions{Start: "domain:" + snap.Domain, MaxHops: 3, MaxPaths: 80})
	entries, _ := s.Store.List(snap.Domain, store.KindScan)
	cov := coverage.Build(coverage.Input{Snapshot: snap, Domain: snap.Domain,
		Now:               func() time.Time { return time.Now().UTC() },
		RelationshipCount: len(rels), PathCount: len(exp.Paths), HistoricalScans: len(entries)})
	writeJSON(w, map[string]any{"scan": e.ID, "coverage": cov})
}

// apiThemeCSS returns the shared design tokens as CSS so the dashboard and the
// HTML report use exactly the same palette. Only known theme names are accepted.
func (s *Server) apiThemeCSS(w http.ResponseWriter, r *http.Request) {
	theme := presentation.ParseTheme(r.URL.Query().Get("name"))
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(presentation.CSSBundle(presentation.Palette(theme))))
}
