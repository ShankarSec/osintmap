// Package relation builds an evidence-aware, explainable relationship graph
// from a snapshot. It is additive: the existing narrative correlation engine
// and asset graph are untouched. No relationship is created without a concrete
// observation in the snapshot, and inferred links are explicitly marked.
package relation

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"osintmap/internal/model"
)

// Relationship is one typed link between two entities.
type Relationship struct {
	ID           string    `json:"id"`
	SourceEntity string    `json:"source_entity"`
	DestEntity   string    `json:"dest_entity"`
	Type         string    `json:"type"`
	Evidence     []string  `json:"evidence,omitempty"`
	Sources      []string  `json:"sources,omitempty"`
	Timestamp    time.Time `json:"timestamp"`
	Confidence   string    `json:"confidence"` // high | medium | low
	Observed     bool      `json:"observed"`   // false = inferred from observations
	Explanation  string    `json:"explanation"`
	Limitations  string    `json:"limitations,omitempty"`
	SourceCount  int       `json:"source_count,omitempty"`
}

// Node and Edge are the graph projection of relationships.
type Node struct {
	ID       string `json:"id"`
	Type     string `json:"type"` // domain | host | ip | cname | ns | mx | certificate | lookalike | email
	Risk     int    `json:"risk,omitempty"`
	Observed bool   `json:"observed"`
}

type Edge struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Relationship string   `json:"relationship"`
	Type         string   `json:"type"`
	Confidence   string   `json:"confidence"`
	Observed     bool     `json:"observed"`
	Evidence     []string `json:"evidence,omitempty"`
	Sources      []string `json:"sources,omitempty"`
	Explanation  string   `json:"explanation"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Options tune graph construction.
type Options struct {
	MaxNodes      int  // 0 = unlimited
	IncludeShared bool // include weak "shares-ip" edges (default false)
	Now           func() time.Time
}

func nodeID(kind, value string) string { return kind + ":" + strings.ToLower(value) }

// Build creates relationships from one snapshot. It never invents entities.
func Build(s *model.Snapshot, o Options) []Relationship {
	if s == nil {
		return nil
	}
	now := time.Now().UTC()
	if o.Now != nil {
		now = o.Now().UTC()
	}
	var out []Relationship
	// evidenceFor selects only the records that actually concern this target.
	// Pointing a relationship at every evidence ID in the snapshot would make
	// provenance meaningless: an analyst must be able to follow one link back
	// to the request that produced it.
	// Evidence targets include the query detail, e.g. "example.com A/AAAA/CNAME"
	// or "example.com NS/MX/TXT/DMARC". Match the host prefix and require the
	// specific query so a DNS answer is not confused with an MX lookup.
	evidenceFor := func(host, kind, contains string) []string {
		var ids []string
		for _, e := range s.Evidence {
			if e.Kind != kind || !strings.EqualFold(e.Target, host) && !strings.HasPrefix(e.Target, host+" ") {
				continue
			}
			if contains != "" && !strings.Contains(e.Target, contains) {
				continue
			}
			ids = append(ids, e.ID)
		}
		return ids
	}

	add := func(srcKind, src, dstKind, dst, typ, confidence string, observed bool, explanation, limitation string, evidence, sources []string) {
		if src == "" || dst == "" {
			return
		}
		out = append(out, Relationship{
			ID:           fmt.Sprintf("R-%03d", len(out)+1),
			SourceEntity: nodeID(srcKind, src), DestEntity: nodeID(dstKind, dst), Type: typ,
			Evidence: unique(evidence), Sources: unique(sources), Timestamp: now,
			Confidence: confidence, Observed: observed, Explanation: explanation, Limitations: limitation,
			SourceCount: len(unique(sources)),
		})
	}

	// Direct DNS facts: the snapshot records them as observed values.
	ipOwners := map[string][]string{}
	for _, a := range s.Assets {
		hostEvidence := evidenceFor(a.Name, "dns", "A/AAAA/CNAME")
		if a.Type == "subdomain" {
			add("domain", s.Domain, "host", a.Name, "subdomain", "high", true,
				"The hostname was discovered as part of the target domain.", "", hostEvidence, sourceNames(s))
		}
		for _, ip := range a.DNS.IPs() {
			ipOwners[ip] = append(ipOwners[ip], a.Name)
			add("host", a.Name, "ip", ip, "resolves", "high", true,
				"DNS returned this address for the host.", "A DNS answer is a point-in-time observation.",
				hostEvidence, sourceNames(s))
		}
		if a.DNS.CNAME != "" {
			add("host", a.Name, "host", a.DNS.CNAME, "cname", "high", true,
				"DNS returned this CNAME target.", "A dangling CNAME does not imply takeover.",
				hostEvidence, sourceNames(s))
		}
	}
	apexEvidence := evidenceFor(s.Domain, "dns", "NS/MX")
	for _, ns := range s.Apex.NS {
		if ns = strings.TrimSpace(ns); ns == "" {
			continue
		}
		add("domain", s.Domain, "ns", ns, "uses", "high", true,
			"The domain publishes this name server.", "", apexEvidence, sourceNames(s))
	}
	for _, mx := range s.Apex.MX {
		// RFC 7505 null MX ("0." or "0 ") is the explicit statement that the
		// domain does not accept mail. It is not a mail server entity.
		mx = strings.TrimSpace(mx)
		if mx == "" || strings.TrimSuffix(mx, ".") == "0" || strings.HasPrefix(mx, ".") {
			continue
		}
		add("domain", s.Domain, "mx", mx, "uses", "high", true,
			"The domain publishes this mail server.", "", apexEvidence, sourceNames(s))
	}

	// Shared hosting is deliberately weak evidence. It is opt-in so a single
	// CDN IP cannot silently suggest a campaign relationship.
	if o.IncludeShared {
		ips := make([]string, 0, len(ipOwners))
		for ip := range ipOwners {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		for _, ip := range ips {
			hosts := unique(ipOwners[ip])
			if len(hosts) < 2 {
				continue
			}
			for i := 0; i < len(hosts); i++ {
				for j := i + 1; j < len(hosts); j++ {
					add("host", hosts[i], "host", hosts[j], "shares-ip", "low", false,
						"Two hosts were observed at the same IP address.",
						"Shared CDN/hosting IPs are common; this does not prove common ownership or maliciousness.",
						nil, sourceNames(s))
				}
			}
		}
	}

	// Certificate reuse: an issuer alone is weak; an identical SAN set seen for
	// two hosts is stronger but still does not prove ownership.
	byIssuer := map[string][]string{}
	for _, a := range s.Assets {
		if a.CT == nil {
			continue
		}
		host := a.Name
		if a.CT.LatestIssuer != "" {
			byIssuer[a.CT.LatestIssuer] = append(byIssuer[a.CT.LatestIssuer], host)
		}
		add("certificate", a.CT.LatestIssuer, "host", host, "certificate-observed", "medium", true,
			"A certificate for this host was observed in a public transparency log via "+
				strings.Join(sourceNames(s), ", ")+"; the source result is the evidence (no host-specific HTTP record is retained).",
			"Transparency-log entries are public observations, not proof of control.",
			nil, sourceNames(s))
	}
	issuers := make([]string, 0, len(byIssuer))
	for k := range byIssuer {
		issuers = append(issuers, k)
	}
	sort.Strings(issuers)
	for _, issuer := range issuers {
		hosts := unique(byIssuer[issuer])
		if len(hosts) < 2 {
			continue
		}
		for i := 0; i < len(hosts); i++ {
			for j := i + 1; j < len(hosts); j++ {
				add("host", hosts[i], "host", hosts[j], "shares-certificate-issuer", "low", false,
					"Both hosts had certificates from the same issuer in the logged period.",
					"A shared CA is common; it is not evidence of a common operator.", nil, sourceNames(s))
			}
		}
	}

	// Look-alikes and leaks are source-reported relationships, not observations.
	if s.Lookalikes != nil {
		for _, c := range s.Lookalikes.Candidates {
			if !c.Registered {
				continue
			}
			add("domain", s.Domain, "lookalike", c.Domain, "similar-domain", "medium", false,
				"A registered look-alike was generated and confirmed by DNS.",
				"A similar name is not automatically phishing; check MX, certificates and content.",
				c.Evidence, append(sourceNames(s), "lookalike:"+c.Technique))
		}
	}
	if s.Leaks != nil {
		for _, m := range s.Leaks.Matches {
			add("email", m.Subject, "domain", s.Domain, "provider-reported-relationship", "medium", false,
				"A leak provider correlated this subject with the investigated domain.",
				"Provider reports can be wrong or stale; confirm before acting.", m.Evidence,
				append(sourceNames(s), "leak:"+m.Provider))
		}
	}

	out = mergeDuplicates(out)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ID < out[j].ID
	})
	for i := range out {
		out[i].ID = fmt.Sprintf("R-%03d", i+1)
	}
	return out
}

func sourceNames(s *model.Snapshot) []string {
	var out []string
	for _, src := range s.Sources {
		if src.Error == "" {
			out = append(out, src.Name)
		} else {
			out = append(out, src.Name+" (failed)")
		}
	}
	return out
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// mergeDuplicates combines identical (source,dest,type) links. Stronger
// evidence is never overwritten by weaker evidence: confidence is the maximum
// and all evidence/source identities are preserved. Disagreeing sources are
// represented explicitly in Limitations rather than collapsed.
func mergeDuplicates(in []Relationship) []Relationship {
	type key struct{ a, b, t string }
	groups := map[key]*Relationship{}
	var order []key
	for _, r := range in {
		k := key{r.SourceEntity, r.DestEntity, r.Type}
		existing, ok := groups[k]
		if !ok {
			cp := r
			groups[k] = &cp
			order = append(order, k)
			continue
		}
		existing.Evidence = unique(append(existing.Evidence, r.Evidence...))
		existing.Sources = unique(append(existing.Sources, r.Sources...))
		existing.SourceCount = len(existing.Sources)
		if rank(r.Confidence) > rank(existing.Confidence) {
			existing.Confidence = r.Confidence
		}
		existing.Observed = existing.Observed || r.Observed
		if len(existing.Sources) > 1 && !strings.Contains(existing.Limitations, "multiple sources") {
			existing.Limitations = strings.TrimSpace(existing.Limitations + " Reported by multiple sources; values were not collapsed.")
		}
	}
	out := make([]Relationship, 0, len(order))
	for _, k := range order {
		out = append(out, *groups[k])
	}
	return out
}

func rank(c string) int {
	switch c {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Graph projects relationships into nodes and edges.
func GraphOf(rels []Relationship, o Options) Graph {
	nodes := map[string]Node{}
	edges := make([]Edge, 0, len(rels))
	for _, r := range rels {
		nodes[r.SourceEntity] = Node{ID: r.SourceEntity, Type: splitID(r.SourceEntity), Observed: true}
		nodes[r.DestEntity] = Node{ID: r.DestEntity, Type: splitID(r.DestEntity), Observed: r.Observed}
		edges = append(edges, Edge{From: r.SourceEntity, To: r.DestEntity, Relationship: r.ID, Type: r.Type,
			Confidence: r.Confidence, Observed: r.Observed, Evidence: r.Evidence, Sources: r.Sources,
			Explanation: r.Explanation})
	}
	g := Graph{Edges: edges}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool { return g.Edges[i].Relationship < g.Edges[j].Relationship })
	if o.MaxNodes > 0 && len(g.Nodes) > o.MaxNodes {
		g.Nodes = g.Nodes[:o.MaxNodes]
		keep := map[string]bool{}
		for _, n := range g.Nodes {
			keep[n.ID] = true
		}
		filtered := g.Edges[:0]
		for _, e := range g.Edges {
			if keep[e.From] && keep[e.To] {
				filtered = append(filtered, e)
			}
		}
		g.Edges = filtered
	}
	return g
}

func splitID(id string) string {
	if i := strings.IndexByte(id, ':'); i >= 0 {
		return id[:i]
	}
	return "entity"
}

// Path is an ordered, evidence-backed investigation chain.
type Path struct {
	Entities      []string       `json:"entities"`
	Relationships []Relationship `json:"relationships"`
	Explanation   string         `json:"explanation"`
}

// Paths returns bounded breadth-first paths from start to every reachable
// entity. Only existing relationships are traversed; inferred steps are kept
// with their confidence and limitation so the analyst can see them.
func Paths(rels []Relationship, start string, maxHops int) []Path {
	if maxHops <= 0 {
		maxHops = 4
	}
	adj := map[string][]Relationship{}
	for _, r := range rels {
		adj[r.SourceEntity] = append(adj[r.SourceEntity], r)
		rev := r
		rev.SourceEntity, rev.DestEntity = r.DestEntity, r.SourceEntity
		adj[r.DestEntity] = append(adj[r.DestEntity], rev)
	}
	type state struct {
		path []Relationship
		end  string
	}
	seen := map[string]bool{start: true}
	queue := []state{{end: start}}
	var out []Path
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if len(cur.path) >= maxHops {
			continue
		}
		for _, r := range adj[cur.end] {
			if seen[r.DestEntity] {
				continue
			}
			seen[r.DestEntity] = true
			next := state{path: append(append([]Relationship{}, cur.path...), r), end: r.DestEntity}
			entities := []string{start}
			for _, link := range next.path {
				entities = append(entities, link.DestEntity)
			}
			var parts []string
			for _, link := range next.path {
				mark := "observed"
				if !link.Observed {
					mark = "inferred"
				}
				parts = append(parts, fmt.Sprintf("%s --[%s, %s confidence, %s]--> %s (%s)",
					link.SourceEntity, link.Type, link.Confidence, mark, link.DestEntity, link.Explanation))
			}
			out = append(out, Path{Entities: entities, Relationships: next.path, Explanation: strings.Join(parts, "\n")})
			queue = append(queue, next)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Relationships) < len(out[j].Relationships) })
	return out
}

// JSON exports the graph for offline tooling (no remote assets, no CDN).
func (g Graph) JSON() ([]byte, error) { return json.MarshalIndent(g, "", "  ") }
