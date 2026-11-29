package relation

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

var p6now = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func rel(id, src, dst, typ, conf string, observed bool, ev, sources []string, when time.Time) Relationship {
	return Relationship{ID: id, SourceEntity: src, DestEntity: dst, Type: typ,
		Confidence: conf, Observed: observed, Evidence: ev, Sources: sources,
		Timestamp: when, Explanation: typ + " " + src + " -> " + dst}
}

func TestPhase6DirectAndMultiHop(t *testing.T) {
	rels := []Relationship{
		rel("R1", "domain:a.com", "host:www.a.com", "subdomain", "high", true, []string{"E1"}, []string{"dns"}, p6now),
		rel("R2", "host:www.a.com", "ip:1.2.3.4", "resolves", "high", true, []string{"E2"}, []string{"dns"}, p6now),
		rel("R3", "ip:1.2.3.4", "certificate:CA", "certificate-observed", "medium", true, []string{"E3"}, []string{"ct"}, p6now),
	}
	exp := Explore(rels, ExploreOptions{Start: "domain:a.com", MaxHops: 3})
	if len(exp.Paths) != 3 || exp.Truncated {
		t.Fatalf("expected 3 paths, got %d %+v", len(exp.Paths), exp)
	}
	if len(exp.Paths[0].Relationships) != 1 || len(exp.Paths[2].Relationships) != 3 {
		t.Fatal("path depths wrong")
	}
	q := map[string]float64{"E1": 1, "E2": 1, "E3": 1}
	sc := map[string]float64{"dns": 1, "ct": 1}
	ranked := RankPaths(exp.Paths, RankOptions{EvidenceQuality: q, SourceReliability: sc, Now: func() time.Time { return p6now }})
	if len(ranked) != 3 {
		t.Fatal("ranking lost paths")
	}
	if ranked[0].Score <= ranked[2].Score {
		t.Fatalf("shorter well-evidenced path should rank higher: %+v", ranked)
	}
	if len(ranked[0].Reasons) != 8 {
		t.Fatalf("expected 8 explained factors, got %d", len(ranked[0].Reasons))
	}
	sum := 0.0
	for _, r := range ranked[0].Reasons {
		sum += r.Contribution
		if r.Explanation == "" {
			t.Fatal("factor without explanation")
		}
	}
	if sum <= 0 || sum > 1.0001 {
		t.Fatalf("score out of range: %.3f", sum)
	}
}

func TestPhase6CycleDetection(t *testing.T) {
	rels := []Relationship{
		rel("R1", "domain:a.com", "host:b.com", "resolves", "high", true, nil, []string{"dns"}, p6now),
		rel("R2", "host:b.com", "domain:a.com", "cname", "high", true, nil, []string{"dns"}, p6now),
	}
	exp := Explore(rels, ExploreOptions{Start: "domain:a.com", MaxHops: 6})
	if exp.CyclesSkipped == 0 {
		t.Fatal("cycle was not detected")
	}
	if len(exp.Paths) > 2 {
		t.Fatalf("cycle produced unbounded paths: %d", len(exp.Paths))
	}
}

func TestPhase6DuplicateAndInvalidRelationships(t *testing.T) {
	good := rel("R1", "domain:a.com", "host:b.com", "resolves", "high", true, nil, []string{"dns"}, p6now)
	dup := good
	invalid := rel("", "", "host:x.com", "resolves", "high", true, nil, nil, p6now)
	exp := Explore([]Relationship{good, dup, invalid}, ExploreOptions{Start: "domain:a.com"})
	if exp.DuplicatesSkipped != 1 || exp.InvalidSkipped != 1 {
		t.Fatalf("dedup/invalid accounting wrong: %+v", exp)
	}
}

func TestPhase6ConflictsAndWeakEvidence(t *testing.T) {
	strong := rel("R1", "domain:a.com", "ip:1.1.1.1", "resolves", "high", true,
		[]string{"E1"}, []string{"dns"}, p6now)
	weak := rel("R2", "domain:a.com", "host:suspicious.com", "shares-ip", "low", false,
		nil, []string{"ct"}, p6now)
	weak.Limitations = "Reported by multiple sources; values were not collapsed."
	ranked := RankPaths([]Path{
		{Entities: []string{"domain:a.com", "ip:1.1.1.1"}, Relationships: []Relationship{strong}},
		{Entities: []string{"domain:a.com", "host:suspicious.com"}, Relationships: []Relationship{weak}},
	}, RankOptions{EvidenceQuality: map[string]float64{"E1": 1},
		SourceReliability: map[string]float64{"dns": 1, "ct": 0.8}, Now: func() time.Time { return p6now }})
	if ranked[0].Score <= ranked[1].Score {
		t.Fatalf("weak inferred path ranked too high: %+v", ranked)
	}
	joined := strings.Join(ranked[1].Warnings, " ")
	if !strings.Contains(joined, "inferred") || !strings.Contains(joined, "conflict") || !strings.Contains(joined, "ownership") {
		t.Fatalf("missing caveats: %s", joined)
	}
	if !strings.Contains(ranked[1].Explanation, "relative") {
		t.Fatal("score explanation missing false-precision caveat")
	}
}

func TestPhase6MissingEvidenceAndStale(t *testing.T) {
	stale := rel("R1", "domain:a.com", "ip:1.1.1.1", "resolves", "high", true,
		[]string{"E-UNKNOWN"}, []string{"unknown-source"}, p6now.Add(-200*24*time.Hour))
	ranked := RankPaths([]Path{{Entities: []string{"domain:a.com", "ip:1.1.1.1"},
		Relationships: []Relationship{stale}}}, RankOptions{Now: func() time.Time { return p6now }})
	if len(ranked) != 1 || len(ranked[0].Warnings) < 3 {
		t.Fatalf("expected missing-evidence/source/stale warnings: %+v", ranked)
	}
	if ranked[0].Level == "higher-priority" || ranked[0].Score >= 0.7 {
		t.Fatalf("stale unevidenced path must not rank as high priority: %.2f %s", ranked[0].Score, ranked[0].Level)
	}
}

func TestPhase6HistoricalRelationships(t *testing.T) {
	old := rel("R1", "domain:a.com", "host:old.a.com", "subdomain", "high", true,
		[]string{"E1"}, []string{"snapshot"}, p6now.Add(-180*24*time.Hour))
	recent := rel("R2", "domain:a.com", "host:new.a.com", "subdomain", "high", true,
		[]string{"E1"}, []string{"snapshot"}, p6now)
	ranked := RankPaths([]Path{
		{Entities: []string{"domain:a.com", "host:old.a.com"}, Relationships: []Relationship{old}},
		{Entities: []string{"domain:a.com", "host:new.a.com"}, Relationships: []Relationship{recent}},
	}, RankOptions{EvidenceQuality: map[string]float64{"E1": 1},
		SourceReliability: map[string]float64{"snapshot": 1}, Now: func() time.Time { return p6now }})
	if ranked[0].Path.Entities[1] != "host:new.a.com" {
		t.Fatal("fresh relationship should outrank a stale one")
	}
}

func TestPhase6LimitsAndTruncation(t *testing.T) {
	rels := make([]Relationship, 0, 300)
	for i := 0; i < 300; i++ {
		rels = append(rels, rel(fmt.Sprintf("R%03d", i+1), "domain:a.com",
			fmt.Sprintf("host:h%03d.com", i), "subdomain", "high", true, nil, []string{"dns"}, p6now))
	}
	exp := Explore(rels, ExploreOptions{Start: "domain:a.com", MaxPaths: 10, MaxNodes: 20})
	if !exp.Truncated || len(exp.Paths) > 10 || len(exp.Reasons) == 0 {
		t.Fatalf("limits not honoured: %+v", exp)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	exp = Explore(rels, ExploreOptions{Ctx: ctx, Start: "domain:a.com"})
	if !exp.Truncated {
		t.Fatal("cancellation must truncate")
	}
}

func TestPhase6DeterministicAndLargeGraph(t *testing.T) {
	rels := make([]Relationship, 0, 500)
	for i := 0; i < 500; i++ {
		rels = append(rels, rel(fmt.Sprintf("R%03d", i+1), "domain:a.com",
			fmt.Sprintf("host:h%03d.com", i), "subdomain", "high", true,
			[]string{"E1"}, []string{"dns"}, p6now))
	}
	a := BuildInvestigation(rels, "domain:a.com", ExploreOptions{MaxHops: 2, MaxPaths: 100},
		RankOptions{Now: func() time.Time { return p6now }})
	b := BuildInvestigation(rels, "domain:a.com", ExploreOptions{MaxHops: 2, MaxPaths: 100},
		RankOptions{Now: func() time.Time { return p6now }})
	if a.Explainability == "" || len(a.Warnings) == 0 {
		t.Fatal("missing explainability/warnings")
	}
	for i := range a.Paths {
		if a.Paths[i].Score != b.Paths[i].Score || a.Paths[i].Explanation != b.Paths[i].Explanation {
			t.Fatal("non-deterministic ranking")
		}
	}
	text := HumanReadable(a)
	if !strings.Contains(text, "INVESTIGATION GRAPH") || !strings.Contains(text, "factor") {
		t.Fatal("human readable output incomplete")
	}
}

func TestPhase6InvalidGraphInput(t *testing.T) {
	bad := []Relationship{
		rel("R1", "", "host:b.com", "resolves", "high", true, nil, nil, p6now),
		rel("R2", "domain:a.com", "", "resolves", "high", true, nil, nil, p6now),
	}
	exp := Explore(bad, ExploreOptions{Start: "domain:a.com"})
	if exp.InvalidSkipped != 2 || len(exp.Paths) != 0 {
		t.Fatalf("invalid graph not handled: %+v", exp)
	}
	if got := RankPaths(nil, RankOptions{}); len(got) != 0 {
		t.Fatal("nil ranking should be empty")
	}
}
