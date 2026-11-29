package graph

import (
	"strings"
	"testing"

	"osintmap/internal/model"
)

func TestBuild(t *testing.T) {
	s := &model.Snapshot{Domain: "example.com",
		Apex: model.Apex{NS: []string{"ns1.x.net"}, MX: []string{"10 mx.example.com"}, Services: []string{"Google"}},
		Assets: []model.Asset{
			{Name: "example.com", Type: "apex", Alive: true, DNS: model.DNSRecords{A: []string{"1.1.1.1"}}},
			{Name: "a.b.example.com", Alive: true, DNS: model.DNSRecords{A: []string{"1.1.1.1"}, CNAME: "x.github.io"}},
		},
		Lookalikes: &model.LookalikeScan{Candidates: []model.LookalikeCandidate{{Domain: "exmple.com", Registered: true, Level: "high"}}},
	}
	g := Build(s)
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		ids[n.ID] = true
	}
	for _, want := range []string{"host:example.com", "host:b.example.com", "host:a.b.example.com", "ip:1.1.1.1", "cname:x.github.io", "ns:ns1.x.net", "mx:mx.example.com", "svc:Google", "look:exmple.com"} {
		if !ids[want] {
			t.Errorf("missing node %s", want)
		}
	}
	ips := 0
	for _, n := range g.Nodes {
		if n.Type == "ip" {
			ips++
		}
	}
	if ips != 1 {
		t.Errorf("shared IP must be one node, got %d", ips)
	}
	if j, err := g.JSON(); err != nil || !strings.Contains(string(j), `"edges"`) {
		t.Fatal("json")
	}
	if !strings.HasPrefix(g.DOT(), "digraph osintmap") {
		t.Fatal("dot")
	}
}
