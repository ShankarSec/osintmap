package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"osintmap/internal/coverage"
	"osintmap/internal/relation"
	"osintmap/internal/store"
)

// cmdCoverage is the Phase 11 command. It is offline and read-only.
func cmdCoverage(args []string, stdout, stderr io.Writer) int {
	fs := newFS("coverage", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	pos, code, ok := parseOrExit(fs, args, 1,
		"osintmap coverage <domain> [--scan ID] [--format txt|json]", stderr)
	if !ok {
		return code
	}
	if !checkFormat(*format, stderr) {
		return 2
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	dom := normalizedDomain(pos[0])
	snap, entry, err := loadScanForIntel(dom, *scanID, cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	now := time.Now().UTC()
	rels := relation.Build(snap, relation.Options{Now: func() time.Time { return now }})
	exploration := relation.Explore(rels, relation.ExploreOptions{Start: "domain:" + snap.Domain,
		MaxHops: 4, MaxPaths: 200, MaxNodes: 200})
	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	entries, _ := st.List(dom, store.KindScan)
	cov := coverage.Build(coverage.Input{Snapshot: snap, Domain: dom,
		Now:               func() time.Time { return now },
		RelationshipCount: len(rels), PathCount: len(exploration.Paths),
		HistoricalScans: len(entries)})
	if *format == "json" {
		out := struct {
			Scan     string            `json:"scan"`
			Coverage coverage.Coverage `json:"coverage"`
		}{entry.ID, cov}
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	log.Resultf("%s: %d capabilities assessed, %d blind spot(s) (scan %s)", dom,
		len(cov.Capabilities), len(cov.Gaps), entry.ID)
	fmt.Fprint(stdout, coverage.RenderTXT(cov))
	return 0
}
