package correlation

import (
	"sort"
	"strings"

	"osintmap/internal/iocs"
)

// Graph produces a graph-ready dataset from records and findings. It is
// compatible with the dashboard graph format used by internal/iocs and
// internal/relation.
func Graph(records []Record, findings []Finding) iocs.Graph {
	nodes := map[string]iocs.GraphNode{}
	add := func(id, typ, value string) {
		if id == "" {
			return
		}
		nodes[id] = iocs.GraphNode{ID: id, Type: iocs.Type(typ), Value: value}
	}
	for _, r := range records {
		if r.CaseID != "" {
			add("case:"+r.CaseID, "hostname", "case:"+r.CaseID)
		}
		if r.EmailID != "" {
			add("email:"+r.EmailID, "email", r.EmailID)
		}
		if r.CampaignID != "" {
			add("campaign:"+r.CampaignID, "hostname", "campaign:"+r.CampaignID)
		}
		for _, d := range r.Domains {
			add("domain:"+strings.ToLower(d), "domain", d)
		}
		for _, ip := range r.IPs {
			add("ipv4:"+strings.ToLower(ip), "ipv4", ip)
		}
		for _, h := range r.Hashes {
			add("sha256:"+strings.ToLower(h), "sha256", h)
		}
	}
	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := iocs.Graph{Nodes: make([]iocs.GraphNode, 0, len(ids)), Edges: Relationships(findings)}
	for _, id := range ids {
		out.Nodes = append(out.Nodes, nodes[id])
	}
	return out
}
