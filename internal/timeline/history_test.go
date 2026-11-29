package timeline

import (
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
)

func snap(id string, when time.Time, hosts []string, sourcesOK bool) *model.Snapshot {
	s := &model.Snapshot{Domain: "example.com", StartedAt: when, FinishedAt: when.Add(time.Second),
		Version: model.SnapshotVersion,
		Sources: []model.SourceResult{{Name: "certspotter", Count: len(hosts)}},
	}
	if !sourcesOK {
		s.Sources[0].Error = "HTTP 503"
	}
	s.Assets = append(s.Assets, model.Asset{Name: "example.com", Type: "apex",
		DNS: model.DNSRecords{Status: "ok", A: []string{"192.0.2.1"}}})
	for _, h := range hosts {
		s.Assets = append(s.Assets, model.Asset{Name: h, Type: "subdomain",
			DNS: model.DNSRecords{Status: "ok", A: []string{"192.0.2.2"}}})
	}
	return s
}

var t0 = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
var t1 = t0.Add(24 * time.Hour)

func TestSafeDiffSuppressesFailures(t *testing.T) {
	older := snap("old", t0, []string{"www.example.com", "gone.example.com"}, true)
	newer := snap("new", t1, []string{"www.example.com"}, false) // provider failed

	d, warnings := SafeDiff(older, newer)
	if len(d.RemovedHosts) != 0 {
		t.Errorf("collection failure was reported as removal: %v", d.RemovedHosts)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "suppressed") {
		t.Fatalf("no explanation for suppressed removal: %v", warnings)
	}

	// A clean newer scan still reports a genuine removal.
	clean := snap("clean", t1, []string{"www.example.com"}, true)
	d2, w2 := SafeDiff(older, clean)
	if len(d2.RemovedHosts) != 1 || d2.RemovedHosts[0] != "gone.example.com" || len(w2) != 0 {
		t.Errorf("genuine removal not reported: %+v %v", d2, w2)
	}
}

func TestSafeDiffSuppressesDNSError(t *testing.T) {
	older := snap("old", t0, []string{"www.example.com"}, true)
	newer := snap("new", t1, []string{}, true)
	newer.Assets[0].DNS.Status = "error" // DNS timeout, not a disappearance
	d, warnings := SafeDiff(older, newer)
	if len(d.WentDark) != 0 {
		t.Errorf("DNS error reported as stopped resolving: %v", d.WentDark)
	}
	if len(warnings) == 0 {
		t.Error("DNS failure not explained")
	}
}

func TestSafeDiffSuppressesProbeErrorFinding(t *testing.T) {
	older := snap("old", t0, nil, true)
	older.Findings = []model.Finding{{ID: "F1", Asset: "example.com", Title: "missing security headers", Category: "headers"}}
	newer := snap("new", t1, nil, true)
	newer.Assets[0].Web = &model.WebInfo{Error: "TLS handshake timeout"}
	d, warnings := SafeDiff(older, newer)
	if len(d.ResolvedFindings) != 0 || len(warnings) == 0 {
		t.Errorf("failed probe reported a resolved finding: %+v %v", d.ResolvedFindings, warnings)
	}
}

func TestSafeDiffIgnoresOrderingAndFormatting(t *testing.T) {
	a := snap("a", t0, nil, true)
	b := snap("b", t1, nil, true)
	a.Assets[0].DNS.A = []string{"192.0.2.1", "192.0.2.2"}
	b.Assets[0].DNS.A = []string{"192.0.2.2", "192.0.2.1"} // same set, different order
	_, warnings := SafeDiff(a, b)
	if len(warnings) != 0 {
		t.Errorf("pure reordering produced a warning: %v", warnings)
	}
}

func TestObservationsAndTimeline(t *testing.T) {
	older := snap("old", t0, []string{"www.example.com", "old.example.com"}, true)
	newer := snap("new", t1, []string{"www.example.com"}, false) // incomplete
	obs := BuildObservations([]*model.Snapshot{newer, older})    // deliberately unsorted input
	byKey := map[string]Observation{}
	for _, o := range obs {
		byKey[o.Type+":"+o.Entity] = o
	}
	www := byKey["host:www.example.com"]
	if www.Count != 2 || !www.FirstSeen.Equal(t0) || !www.LastSeen.Equal(t1) || www.Status != "current" {
		t.Errorf("bad www observation: %+v", www)
	}
	old := byKey["host:old.example.com"]
	if old.Status != "unknown" || old.Count != 1 {
		t.Errorf("incomplete latest scan must not prove removal: %+v", old)
	}
	if byKey["domain:example.com"].Status != "current" {
		t.Error("domain observation missing")
	}
	for _, o := range obs {
		if o.Hash == "" || o.Confidence == "" {
			t.Errorf("incomplete observation: %+v", o)
		}
	}

	events := BuildTimeline([]*model.Snapshot{older, newer})
	if len(events) < 3 {
		t.Fatalf("too few timeline events: %d", len(events))
	}
	for i := 1; i < len(events); i++ {
		if events[i].ObservedAt.Before(events[i-1].ObservedAt) {
			t.Fatal("timeline is not chronological")
		}
	}
	warn := 0
	snapshot := 0
	for _, e := range events {
		if e.SourceEventTime != "" {
			t.Error("source event time fabricated")
		}
		switch e.Type {
		case "collection-warning":
			warn++
		case "snapshot":
			snapshot++
		}
	}
	if warn == 0 || snapshot != 2 {
		t.Errorf("warnings=%d snapshot events=%d", warn, snapshot)
	}
}

func TestHistoricalOnlyFromCleanLatest(t *testing.T) {
	a := snap("a", t0, []string{"gone.example.com"}, true)
	b := snap("b", t1, nil, true)
	obs := BuildObservations([]*model.Snapshot{a, b})
	for _, o := range obs {
		if o.Entity == "gone.example.com" && o.Status != "historical" {
			t.Errorf("clean scan should mark absence as historical: %+v", o)
		}
	}
}
