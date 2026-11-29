package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"osintmap/internal/relation"
	"osintmap/internal/store"
)

// cmdInvestigate renders evidence-aware relationships and bounded investigation
// paths for a stored scan. It is read-only and offline: no new requests are made.
func cmdInvestigate(args []string, stdout, stderr io.Writer) int {
	// Phase 6 adds an optional subcommand. The original single-domain form is
	// preserved exactly: any first argument other than "paths" is treated as
	// the domain, so existing scripts keep working unchanged.
	if len(args) > 0 && args[0] == "paths" {
		return cmdInvestigatePaths(args[1:], stdout, stderr)
	}
	fs := newFS("investigate", stderr)
	var c common
	c.bind(fs)
	maxHops := fs.Int("max-hops", 4, "maximum number of relationship steps in a path")
	weak := fs.Bool("shared", false, "include weak shared-IP / shared-issuer relationships")
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap investigate <domain> [--scan ID] [--max-hops N] [--shared] [--format txt|json]", stderr)
	if !ok {
		return code
	}
	if *format != "txt" && *format != "json" {
		fmt.Fprintln(stderr, "error: --format must be txt or json")
		return 2
	}
	if *maxHops < 1 || *maxHops > 8 {
		fmt.Fprintln(stderr, "error: --max-hops must be between 1 and 8")
		return 2
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pos[0]), "."))
	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	entries, err := st.List(dom, store.KindScan)
	if err != nil || len(entries) == 0 {
		log.Errorf("no stored scans for %s", dom)
		return 1
	}
	entry := entries[len(entries)-1]
	if *scanID != "" {
		found := false
		for _, e := range entries {
			if strings.HasPrefix(e.ID, *scanID) {
				entry, found = e, true
				break
			}
		}
		if !found {
			log.Errorf("scan %q not found for %s", *scanID, dom)
			return 1
		}
	}
	snap, err := st.LoadScan(entry)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	rels := relation.Build(snap, relation.Options{
		IncludeShared: *weak, MaxNodes: 200,
		Now: func() time.Time { return time.Now() },
	})
	g := relation.GraphOf(rels, relation.Options{MaxNodes: 200})
	paths := relation.Paths(rels, "domain:"+dom, *maxHops)

	if *format == "json" {
		b, err := json.MarshalIndent(struct {
			Scan          string                  `json:"scan"`
			Relationships []relation.Relationship `json:"relationships"`
			Graph         relation.Graph          `json:"graph"`
			Paths         []relation.Path         `json:"paths"`
		}{entry.ID, rels, g, paths}, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}

	log.Resultf("%s: %d relationships, %d nodes, %d investigation paths (scan %s)", dom, len(rels), len(g.Nodes), len(paths), entry.ID)
	fmt.Fprintln(stdout, "RELATIONSHIPS")
	for _, r := range rels {
		observed := "inferred"
		if r.Observed {
			observed = "observed"
		}
		fmt.Fprintf(stdout, "  %s  %s --[%s]--> %s  %s/%s  sources=%d\n",
			r.ID, r.SourceEntity, r.Type, r.DestEntity, r.Confidence, observed, r.SourceCount)
		fmt.Fprintf(stdout, "      why: %s\n", r.Explanation)
		if r.Limitations != "" {
			fmt.Fprintf(stdout, "      limit: %s\n", r.Limitations)
		}
		if len(r.Evidence) > 0 {
			fmt.Fprintf(stdout, "      evidence: %s\n", strings.Join(r.Evidence, ", "))
		}
	}
	fmt.Fprintln(stdout, "INVESTIGATION PATHS")
	if len(paths) == 0 {
		fmt.Fprintln(stdout, "  (none: no evidence-backed relationships from this domain)")
	}
	for i, p := range paths {
		fmt.Fprintf(stdout, "  Path %d (%d steps)\n%s\n", i+1, len(p.Relationships), indent(p.Explanation))
	}
	return 0
}

func indent(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = "      " + lines[i]
	}
	return strings.Join(lines, "\n")
}
