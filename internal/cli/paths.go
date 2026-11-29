package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/relation"
)

// cmdInvestigatePaths is the Phase 6 view: bounded exploration plus
// explainable ranking of evidence-backed investigation paths.
func cmdInvestigatePaths(args []string, stdout, stderr io.Writer) int {
	fs := newFS("investigate paths", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	maxHops := fs.Int("max-hops", 4, "maximum relationship steps (1-8)")
	maxPaths := fs.Int("max-paths", 200, "maximum number of paths (1-2000)")
	maxNodes := fs.Int("max-nodes", 200, "maximum graph nodes")
	weak := fs.Bool("shared", false, "include weak shared-IP / shared-issuer relationships")
	pos, code, ok := parseOrExit(fs, args, 1,
		"osintmap investigate paths <domain> [--scan ID] [--max-hops N] [--max-paths N] [--max-nodes N] [--shared] [--format txt|json]", stderr)
	if !ok {
		return code
	}
	if !checkFormat(*format, stderr) {
		return 2
	}
	if *maxHops < 1 || *maxHops > 8 {
		fmt.Fprintln(stderr, "error: --max-hops must be between 1 and 8")
		return 2
	}
	if *maxPaths < 1 || *maxPaths > 2000 {
		fmt.Fprintln(stderr, "error: --max-paths must be between 1 and 2000")
		return 2
	}
	if *maxNodes < 1 || *maxNodes > 5000 {
		fmt.Fprintln(stderr, "error: --max-nodes must be between 1 and 5000")
		return 2
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	snap, entry, err := loadScanForIntel(normalizedDomain(pos[0]), *scanID, cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	now := time.Now().UTC()
	rels := relation.Build(snap, relation.Options{IncludeShared: *weak, MaxNodes: *maxNodes,
		Now: func() time.Time { return now }})

	// Feed the ranking with real, computed evidence quality rather than a
	// fabricated number. Source reliability uses the snapshot's recorded
	// collection outcome: a failed source is not treated as reliable.
	quality := map[string]float64{}
	prov := evidence.FromSnapshot(snap)
	for _, p := range prov {
		q := evidence.EvaluateQuality(prov, p, now)
		quality[p.ID] = q.Overall
	}
	reliability := map[string]float64{}
	for _, s := range snap.Sources {
		switch {
		case s.Error != "":
			reliability[s.Name+" (failed)"] = 0.1
			reliability[s.Name] = 0.1
		case s.Partial:
			reliability[s.Name+" (partial)"] = 0.5
			reliability[s.Name] = 0.5
		default:
			reliability[s.Name] = 0.9
		}
	}
	inv := relation.BuildInvestigation(rels, "domain:"+snap.Domain,
		relation.ExploreOptions{MaxHops: *maxHops, MaxPaths: *maxPaths, MaxNodes: *maxNodes},
		relation.RankOptions{EvidenceQuality: quality, SourceReliability: reliability,
			Now: func() time.Time { return now }})

	if *format == "json" {
		b, err := json.MarshalIndent(struct {
			Scan          string                 `json:"scan"`
			Investigation relation.Investigation `json:"investigation"`
		}{entry.ID, inv}, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	log.Resultf("%s: %d ranked paths from %d relationships (scan %s)", snap.Domain,
		len(inv.Paths), len(rels), entry.ID)
	fmt.Fprint(stdout, relation.HumanReadable(inv))
	if inv.Exploration.Truncated {
		fmt.Fprintf(stdout, "EXPLORATION TRUNCATED: %s\n", strings.Join(inv.Exploration.Reasons, "; "))
	}
	return 0
}
