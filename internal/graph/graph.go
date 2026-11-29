// Package graph builds the asset relationship graph (domain -> hosts ->
// IPs / CNAME targets / name servers / mail servers) and exports it as
// JSON and Graphviz DOT.
package graph

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"osintmap/internal/model"
)

type Node struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Type  string `json:"type"` // domain | host | ip | cname | ns | mx | service | lookalike
	Alive bool   `json:"alive,omitempty"`
	Risk  int    `json:"risk,omitempty"` // 0-100; hosts/look-alikes carry their own score, IPs and CNAME targets inherit the highest score of the hosts using them
}

type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Rel  string `json:"rel"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

type builder struct {
	g     Graph
	nodes map[string]bool
	edges map[string]bool
}

func (b *builder) node(id, label, typ string, alive bool) {
	if !b.nodes[id] {
		b.nodes[id] = true
		b.g.Nodes = append(b.g.Nodes, Node{ID: id, Label: label, Type: typ, Alive: alive})
	}
}

func (b *builder) edge(from, to, rel string) {
	k := from + "|" + to + "|" + rel
	if !b.edges[k] {
		b.edges[k] = true
		b.g.Edges = append(b.g.Edges, Edge{From: from, To: to, Rel: rel})
	}
}

// Build creates the graph from a snapshot.
func Build(s *model.Snapshot) *Graph {
	b := &builder{nodes: map[string]bool{}, edges: map[string]bool{}}
	root := "host:" + s.Domain
	b.node(root, s.Domain, "domain", true)
	for _, ns := range s.Apex.NS {
		b.node("ns:"+ns, ns, "ns", true)
		b.edge(root, "ns:"+ns, "NS")
	}
	for _, mx := range s.Apex.MX {
		host := mx
		if f := strings.Fields(mx); len(f) == 2 {
			host = f[1]
		}
		b.node("mx:"+host, host, "mx", true)
		b.edge(root, "mx:"+host, "MX")
	}
	for _, svc := range s.Apex.Services {
		b.node("svc:"+svc, svc, "service", true)
		b.edge(root, "svc:"+svc, "uses")
	}
	for _, a := range s.Assets {
		id := "host:" + a.Name
		typ := "host"
		if a.Type == "apex" {
			typ = "domain"
		}
		b.node(id, a.Name, typ, a.Alive)
		if a.Name != s.Domain {
			parent := s.Domain
			if i := strings.IndexByte(a.Name, '.'); i >= 0 && strings.HasSuffix(a.Name[i+1:], s.Domain) {
				parent = a.Name[i+1:]
			}
			if !b.nodes["host:"+parent] {
				b.node("host:"+parent, parent, "host", false)
				b.edge("host:"+s.Domain, "host:"+parent, "subdomain")
			}
			b.edge("host:"+parent, id, "subdomain")
		}
		if a.DNS.CNAME != "" {
			b.node("cname:"+a.DNS.CNAME, a.DNS.CNAME, "cname", false)
			b.edge(id, "cname:"+a.DNS.CNAME, "CNAME")
		}
		for _, ip := range a.DNS.IPs() {
			b.node("ip:"+ip, ip, "ip", true)
			b.edge(id, "ip:"+ip, "resolves")
		}
	}
	if s.Lookalikes != nil {
		for _, c := range s.Lookalikes.Candidates {
			if !c.Registered || c.Level == "none" {
				continue
			}
			id := "look:" + c.Domain
			b.node(id, c.Domain, "lookalike", true)
			b.edge(root, id, "lookalike:"+c.Level)
		}
	}
	b.applyRisk(s)
	sort.Slice(b.g.Nodes, func(i, j int) bool { return b.g.Nodes[i].ID < b.g.Nodes[j].ID })
	sort.Slice(b.g.Edges, func(i, j int) bool {
		a, c := b.g.Edges[i], b.g.Edges[j]
		return a.From+a.To+a.Rel < c.From+c.To+c.Rel
	})
	return &b.g
}

func (g *Graph) JSON() ([]byte, error) { return json.MarshalIndent(g, "", "  ") }

var dotColor = map[string]string{
	"domain": "#2563eb", "host": "#16a34a", "ip": "#d97706", "cname": "#7c3aed",
	"ns": "#0891b2", "mx": "#db2777", "service": "#64748b", "lookalike": "#dc2626",
}

// DOT renders Graphviz source (render with: dot -Tsvg graph.dot -o graph.svg).
func (g *Graph) DOT() string {
	var sb strings.Builder
	sb.WriteString("digraph osintmap {\n  rankdir=LR;\n  node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\", fontsize=10, fontcolor=white];\n")
	for _, n := range g.Nodes {
		color := dotColor[n.Type]
		if color == "" {
			color = "#334155"
		}
		if n.Type == "host" && !n.Alive {
			color = "#94a3b8"
		}
		fmt.Fprintf(&sb, "  %q [label=%q, fillcolor=%q];\n", n.ID, n.Label, color)
	}
	for _, e := range g.Edges {
		fmt.Fprintf(&sb, "  %q -> %q [label=%q, fontsize=8];\n", e.From, e.To, e.Rel)
	}
	sb.WriteString("}\n")
	return sb.String()
}

// applyRisk copies the asset scores onto the nodes and lets IPs, name
// servers etc. inherit the highest score of the hosts that use them.
func (b *builder) applyRisk(s *model.Snapshot) {
	if s.Risk == nil {
		return
	}
	byAsset := map[string]int{}
	for _, a := range s.Risk.Assets {
		byAsset[a.Asset] = a.Score
	}
	look := map[string]int{}
	if s.Lookalikes != nil {
		for _, c := range s.Lookalikes.Candidates {
			look[c.Domain] = c.Score
		}
	}
	idx := map[string]int{}
	for i := range b.g.Nodes {
		n := &b.g.Nodes[i]
		idx[n.ID] = i
		switch n.Type {
		case "host", "domain":
			n.Risk = byAsset[n.Label]
		case "lookalike":
			n.Risk = look[n.Label]
		}
	}
	for _, e := range b.g.Edges {
		f, t := &b.g.Nodes[idx[e.From]], &b.g.Nodes[idx[e.To]]
		if (t.Type == "ip" || t.Type == "cname") && f.Risk > t.Risk {
			t.Risk = f.Risk
		}
	}
}
