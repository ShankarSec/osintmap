package relation

import (
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
)

var fixed = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func TestBuildRelationshipsAndQuality(t *testing.T) {
	s := &model.Snapshot{
		Domain:    "example.com",
		StartedAt: fixed,
		Sources:   []model.SourceResult{{Name: "crtsh", Count: 2}, {Name: "certspotter", Count: 1}},
		Evidence: []model.Evidence{
			{ID: "E1", Kind: "dns", Target: "example.com A/AAAA/CNAME"},
			{ID: "E2", Kind: "dns", Target: "www.example.com A/AAAA/CNAME"},
			{ID: "E3", Kind: "dns", Target: "example.com NS/MX/TXT/DMARC"},
			{ID: "E9", Kind: "http", Target: "rdap.org"},
		},
		Apex: model.Apex{NS: []string{"ns1.example.net"}, MX: []string{"10 mail.example.com", "0 "},
			Evidence: []string{"E1"}},
		Assets: []model.Asset{
			{Name: "example.com", Type: "apex", Evidence: []string{"E2"},
				DNS: model.DNSRecords{A: []string{"192.0.2.1"}, Status: "ok"},
				CT:  &model.CTSummary{LatestIssuer: "R3"}},
			{Name: "www.example.com", Type: "subdomain", Evidence: []string{"E3"},
				DNS: model.DNSRecords{A: []string{"192.0.2.1"}, Status: "ok"},
				CT:  &model.CTSummary{LatestIssuer: "R3"}},
		},
		Lookalikes: &model.LookalikeScan{Candidates: []model.LookalikeCandidate{
			{Domain: "examp1e.com", Registered: true, Technique: "character-substitution", Evidence: []string{"E4"}},
		}},
		Leaks: &model.LeakReport{Matches: []model.LeakMatch{
			{Provider: "hudsonrock", Subject: "user@example.com", Evidence: []string{"E5"}},
		}},
	}

	rels := Build(s, Options{Now: func() time.Time { return fixed }})
	byType := map[string][]Relationship{}
	for _, r := range rels {
		byType[r.Type] = append(byType[r.Type], r)
	}
	for _, want := range []string{"subdomain", "resolves", "cname", "uses", "certificate-observed", "similar-domain", "provider-reported-relationship"} {
		if want == "cname" {
			continue // this snapshot has no CNAME; absence is correct
		}
		if len(byType[want]) == 0 {
			t.Errorf("missing relationship type %q", want)
		}
	}
	if len(byType["shares-ip"]) != 0 {
		t.Error("shares-ip must be opt-in, not silently created")
	}
	for _, r := range byType["resolves"] {
		if !r.Observed || r.Confidence != "high" || len(r.Evidence) == 0 {
			t.Errorf("DNS fact mischaracterised: %+v", r)
		}
		for _, e := range r.Evidence {
			if e != "E1" && e != "E2" {
				t.Errorf("unrelated evidence %s attached to %s", e, r.DestEntity)
			}
		}
	}
	for _, r := range rels {
		if strings.Contains(r.DestEntity, "mx:0") {
			t.Error("RFC 7505 null MX was turned into a mail-server node")
		}
	}
	for _, r := range byType["similar-domain"] {
		if r.Observed || r.Confidence != "medium" || !strings.Contains(r.Limitations, "not automatically phishing") {
			t.Errorf("look-alike overstated: %+v", r)
		}
	}
	for _, r := range byType["provider-reported-relationship"] {
		if r.Observed || r.Confidence != "medium" {
			t.Errorf("provider report overstated: %+v", r)
		}
	}

	weak := Build(s, Options{IncludeShared: true, Now: func() time.Time { return fixed }})
	shared := 0
	issuer := 0
	for _, r := range weak {
		switch r.Type {
		case "shares-ip":
			shared++
			if r.Observed || r.Confidence != "low" || !strings.Contains(r.Limitations, "does not prove") {
				t.Errorf("shared-IP relationship overstated: %+v", r)
			}
		case "shares-certificate-issuer":
			issuer++
			if r.Observed || r.Confidence != "low" || !strings.Contains(r.Limitations, "not evidence") {
				t.Errorf("shared issuer overstated: %+v", r)
			}
		}
	}
	if shared != 1 || issuer != 1 {
		t.Errorf("expected one weak IP and one weak issuer edge, got %d/%d", shared, issuer)
	}
}

func TestMergeDuplicatesPreservesEvidence(t *testing.T) {
	in := []Relationship{
		{SourceEntity: "domain:a", DestEntity: "ip:1", Type: "resolves", Evidence: []string{"E1"}, Sources: []string{"dns"}, Confidence: "high", Observed: true},
		{SourceEntity: "domain:a", DestEntity: "ip:1", Type: "resolves", Evidence: []string{"E2", "E1"}, Sources: []string{"doh"}, Confidence: "medium", Observed: false},
	}
	got := mergeDuplicates(in)
	if len(got) != 1 {
		t.Fatalf("merged into %d relationships", len(got))
	}
	r := got[0]
	if len(r.Evidence) != 2 || len(r.Sources) != 2 || r.SourceCount != 2 {
		t.Errorf("evidence/source identity lost: %+v", r)
	}
	if r.Confidence != "high" || !r.Observed {
		t.Errorf("weaker evidence overwrote stronger: %+v", r)
	}
	if !strings.Contains(r.Limitations, "multiple sources") {
		t.Error("source disagreement not represented")
	}
}

func TestGraphAndPaths(t *testing.T) {
	s := &model.Snapshot{Domain: "example.com", Sources: []model.SourceResult{{Name: "crtsh"}},
		Assets: []model.Asset{
			{Name: "example.com", Type: "apex", DNS: model.DNSRecords{A: []string{"192.0.2.1"}}},
			{Name: "www.example.com", Type: "subdomain", DNS: model.DNSRecords{A: []string{"192.0.2.2"}}},
		}}
	rels := Build(s, Options{Now: func() time.Time { return fixed }})
	g := GraphOf(rels, Options{})
	if len(g.Nodes) == 0 || len(g.Edges) != len(rels) {
		t.Fatalf("graph: %d nodes, %d edges for %d relationships", len(g.Nodes), len(g.Edges), len(rels))
	}
	for _, e := range g.Edges {
		if e.Relationship == "" || e.Confidence == "" || e.Explanation == "" {
			t.Errorf("incomplete graph edge: %+v", e)
		}
	}
	b, err := g.JSON()
	if err != nil || !strings.Contains(string(b), "resolves") {
		t.Fatalf("graph JSON: %v", err)
	}
	paths := Paths(rels, "domain:example.com", 3)
	if len(paths) == 0 {
		t.Fatal("no investigation paths")
	}
	found := false
	for _, p := range paths {
		for _, r := range p.Relationships {
			if r.Type == "resolves" && strings.Contains(p.Explanation, "observed") {
				found = true
			}
		}
		if strings.Contains(strings.Join(p.Entities, " "), "192.0.2.1") {
			found = true
		}
	}
	if !found {
		t.Error("path did not traverse an observed DNS relationship")
	}
	if len(Paths(rels, "domain:unknown.example", 3)) != 0 {
		t.Error("path created from a non-existent entity")
	}
}

func TestEmptyAndBounded(t *testing.T) {
	if r := Build(nil, Options{}); len(r) != 0 {
		t.Errorf("nil snapshot produced relationships: %v", r)
	}
	s := &model.Snapshot{Domain: "example.com", Sources: []model.SourceResult{{Name: "crtsh"}}}
	if r := Build(s, Options{}); len(r) != 0 {
		t.Errorf("empty snapshot produced relationships: %v", r)
	}
	g := GraphOf(Build(&model.Snapshot{Domain: "a", Assets: []model.Asset{
		{Name: "a", Type: "apex", DNS: model.DNSRecords{A: []string{"1", "2", "3", "4"}}},
	}}, Options{}), Options{MaxNodes: 2})
	if len(g.Nodes) > 2 {
		t.Errorf("node cap ignored: %d", len(g.Nodes))
	}
}
