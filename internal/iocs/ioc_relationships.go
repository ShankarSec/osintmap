package iocs

import "osintmap/internal/scoring"

// Relationship verbs are the stable graph edge labels used by the correlation
// and campaign engines. They are intentionally a superset of the older
// asset-graph labels so both can be projected into one dashboard graph.
const (
	RelContains         = "contains"
	RelReferences       = "references"
	RelUses             = "uses"
	RelHosts            = "hosts"
	RelRelatedTo        = "related_to"
	RelTargets          = "targets"
	RelResolvesTo       = "resolves_to"
	RelDelivers         = "delivers"
	RelDrops            = "drops"
	RelCommunicatesWith = "communicates_with"
)

// Relationship is one graph-ready edge. Endpoints are stable "type:value"
// references; Evidence makes the edge explainable.
type Relationship struct {
	From     string             `json:"from"`
	To       string             `json:"to"`
	Type     string             `json:"type"`
	Source   string             `json:"source,omitempty"`
	Evidence []scoring.Evidence `json:"evidence,omitempty"`
}

func Ref(t Type, value string) string { return string(t) + ":" + value }

func newRel(from, to, verb, source string, value string) Relationship {
	return Relationship{
		From: from, To: to, Type: verb, Source: source,
		Evidence: []scoring.Evidence{scoring.NewEvidence("relationship", source, value)},
	}
}

// Graph is a graph-ready projection of indicators and edges.
type Graph struct {
	Nodes []GraphNode    `json:"nodes"`
	Edges []Relationship `json:"edges"`
}

type GraphNode struct {
	ID    string `json:"id"`
	Type  Type   `json:"type"`
	Value string `json:"value"`
}
