package iocs

import (
	"sort"
	"strings"
)

// Correlate builds graph-ready relationships. caseID and campaignID may be
// empty; edges that need them are simply omitted, never invented.
func Correlate(items []Indicator, caseID, campaignID string) Graph {
	bySource := map[string][]Indicator{}
	for _, in := range items {
		bySource[in.Source] = append(bySource[in.Source], in)
	}
	sources := make([]string, 0, len(bySource))
	for s := range bySource {
		sources = append(sources, s)
	}
	sort.Strings(sources)

	var edges []Relationship
	for _, src := range sources {
		list := bySource[src]
		var emails, urls, domains, ips, hashes, files []Indicator
		for _, in := range list {
			switch in.Type {
			case TypeEmail:
				emails = append(emails, in)
			case TypeURL:
				urls = append(urls, in)
			case TypeDomain:
				domains = append(domains, in)
			case TypeIPv4, TypeIPv6:
				ips = append(ips, in)
			case TypeMD5, TypeSHA1, TypeSHA256, TypeSHA512:
				hashes = append(hashes, in)
			case TypeFilename, TypeWindowsPath, TypeLinuxPath:
				files = append(files, in)
			}
		}
		for _, e := range emails {
			for _, u := range urls {
				edges = append(edges, newRel(Ref(TypeEmail, e.Value), Ref(TypeURL, u.Value), RelDelivers, src, e.Value))
			}
			for _, d := range domains {
				edges = append(edges, newRel(Ref(TypeEmail, e.Value), Ref(TypeDomain, d.Value), RelReferences, src, e.Value))
			}
		}
		for _, u := range urls {
			host := URLHost(u.Value)
			if host == "" {
				continue
			}
			edges = append(edges, newRel(Ref(TypeURL, u.Value), Ref(TypeDomain, Display(TypeDomain, host)), RelReferences, src, u.Value))
		}
		for _, d := range domains {
			for _, ip := range ips {
				edges = append(edges, newRel(Ref(TypeDomain, d.Value), Ref(TypeIPv4, ip.Value), RelResolvesTo, src, d.Value))
				edges = append(edges, newRel(Ref(TypeIPv4, ip.Value), Ref(TypeDomain, d.Value), RelHosts, src, ip.Value))
			}
		}
		for _, h := range hashes {
			for _, f := range files {
				edges = append(edges, newRel(Ref(h.Type, h.Value), Ref(f.Type, f.Value), RelDrops, src, h.Value))
			}
		}
	}
	if caseID != "" {
		for _, in := range items {
			edges = append(edges, newRel(Ref(TypeHostname, "case:"+caseID), Ref(in.Type, in.Value), RelContains, in.Source, caseID))
		}
	}
	if campaignID != "" && caseID != "" {
		edges = append(edges, newRel(Ref(TypeHostname, "campaign:"+campaignID), Ref(TypeHostname, "case:"+caseID), RelRelatedTo, "campaign", campaignID))
	}
	for i, ip := range items {
		if ip.Type != TypeIPv4 && ip.Type != TypeIPv6 {
			continue
		}
		for _, other := range items[i+1:] {
			if other.Type != TypeIPv4 && other.Type != TypeIPv6 {
				continue
			}
			edges = append(edges, newRel(Ref(ip.Type, ip.Value), Ref(other.Type, other.Value), RelCommunicatesWith, "co-occurrence", ip.Value))
		}
	}

	seen := map[string]bool{}
	unique := edges[:0]
	for _, e := range edges {
		k := e.From + "|" + e.To + "|" + e.Type
		if seen[k] {
			continue
		}
		seen[k] = true
		unique = append(unique, e)
	}

	nodes := make([]GraphNode, 0, len(items))
	nodeSeen := map[string]bool{}
	for _, in := range items {
		id := Ref(in.Type, in.Value)
		if nodeSeen[id] {
			continue
		}
		nodeSeen[id] = true
		nodes = append(nodes, GraphNode{ID: id, Type: in.Type, Value: in.Value})
	}
	if caseID != "" {
		nodes = append(nodes, GraphNode{ID: Ref(TypeHostname, "case:"+caseID), Type: TypeHostname, Value: "case:" + caseID})
	}
	if campaignID != "" {
		nodes = append(nodes, GraphNode{ID: Ref(TypeHostname, "campaign:"+campaignID), Type: TypeHostname, Value: "campaign:" + campaignID})
	}
	return Graph{Nodes: nodes, Edges: unique}
}

// Verbs returns the full relationship vocabulary, useful for API discovery.
func Verbs() []string {
	return []string{
		RelContains, RelReferences, RelUses, RelHosts, RelRelatedTo,
		RelTargets, RelResolvesTo, RelDelivers, RelDrops, RelCommunicatesWith,
	}
}

// NormaliseValue is used by callers that want to refang for matching only.
func NormaliseValue(v string) string { return strings.ToLower(strings.TrimSpace(v)) }
