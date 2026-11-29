package cli

import (
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	cases "osintmap/internal/cases"
	"osintmap/internal/coverage"
	"osintmap/internal/evidence"
	"osintmap/internal/priority"
	"osintmap/internal/relation"
	"osintmap/internal/report"
	"osintmap/internal/repro"
	"osintmap/internal/sources"
	"osintmap/internal/store"
)

// cmdFinalReport composes every Phase 5-11 capability into one offline report
// folder. It performs no new collection: all inputs come from stored data.
func cmdFinalReport(args []string, stdout, stderr io.Writer) int {
	fs := newFS("final-report", stderr)
	var c common
	c.bind(fs)
	reportSpec := fs.String("report", "txt,html", "txt, html, pdf or all")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	caseID := fs.String("case", "", "optional case ID to attach as context")
	maxHops := fs.Int("max-hops", 4, "maximum investigation path depth")
	pos, code, ok := parseOrExit(fs, args, 1,
		"osintmap final-report <domain> [--scan ID] [--report txt,html,pdf] [--case ID] [--max-hops N]", stderr)
	if !ok {
		return code
	}
	if *maxHops < 1 || *maxHops > 8 {
		fmt.Fprintln(stderr, "error: --max-hops must be between 1 and 8")
		return 2
	}
	formats, unsupported, err := report.ParseFormats(*reportSpec)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if len(unsupported) > 0 {
		fmt.Fprintln(stderr, "warning: unsupported formats:", strings.Join(unsupported, ", "))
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

	// Phase 5 — provenance and quality.
	prov := evidence.FromSnapshot(snap)
	quality := map[string]float64{}
	for _, p := range prov {
		quality[p.ID] = evidence.EvaluateQuality(prov, p, now).Overall
	}

	// Phase 6 — bounded, ranked, evidence-backed investigation paths.
	rels := relation.Build(snap, relation.Options{Now: func() time.Time { return now }})
	registry := buildSourceRegistry(snap, snap.StartedAt)
	reliabilities := registry.EvaluateAll(now)
	reliabilityMap := map[string]float64{}
	for _, r := range reliabilities {
		reliabilityMap[r.SourceID] = r.Score
	}
	inv := relation.BuildInvestigation(rels, "domain:"+snap.Domain,
		relation.ExploreOptions{MaxHops: *maxHops, MaxPaths: 200, MaxNodes: 200},
		relation.RankOptions{EvidenceQuality: quality, SourceReliability: reliabilityMap,
			Now: func() time.Time { return now }})

	// Phase 7 — source reliability and disagreements.
	observations := sourceObservations(snap, snap.StartedAt)
	disagreements := sources.Detect(observations, now)

	// Phase 9 — transparent prioritization and analyst decisions.
	items := priorityItemsFromSnapshot(snap, now)
	scores := priority.Evaluate(items, priority.Options{Now: func() time.Time { return now }})
	recs := priority.Recommend(scores, items, now)
	decisionStore := priority.DecisionStore{Dir: filepath.Join(cfg.DataDir, "decisions")}
	decisions, _ := decisionStore.List()
	annotated := priority.ApplyDecisions(recs, decisions)

	// Phase 10 — reproducibility manifest and verification.
	man, err := repro.Build(snap, repro.BuildOptions{ScanID: entry.ID, Config: cfg,
		GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Now: func() time.Time { return now }})
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	ver := repro.Verify(man, man.EvidenceRefs, cfg)
	if len(ver.Problems) > 0 {
		log.Warnf("reproducibility verification problems: %s", strings.Join(ver.Problems, "; "))
	}

	// Phase 11 — coverage and blind spots.
	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	entries, _ := st.List(snap.Domain, store.KindScan)
	cov := coverage.Build(coverage.Input{Snapshot: snap, Domain: snap.Domain,
		Now: func() time.Time { return now }, RelationshipCount: len(rels),
		PathCount: len(inv.Paths), HistoricalScans: len(entries)})

	d := &report.Data{Tool: snap.Tool, Domain: snap.Domain, Kind: "scan",
		Generated: now, Snapshot: snap,
		Provenance: prov, Investigation: &inv, Reliability: reliabilities,
		Disagreements: disagreements, Priorities: scores, Recommendations: annotated,
		Coverage: &cov, ReproManifest: &man}

	if *caseID != "" {
		caseStore := caseStoreFor(cfg.DataDir)
		cse, err := caseStore.Open(*caseID)
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		man2, err := loadManifest(caseStore, cse.ID)
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		cr := cases.BuildReport(cse, man2)
		d.CaseReport = &cr
	}

	folder, err := report.NewFolder(cfg.ReportsDir, snap.Domain, now, "-final")
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	// Write the manifest BEFORE report.Write, which finalises SHA256SUMS.txt.
	// Writing it afterwards would leave an unhashed extra file in the folder.
	if err := repro.Write(folder, man); err != nil {
		log.Errorf("%v", err)
		return 1
	}
	written, err := report.Write(folder, d, formats, nil)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	log.Resultf("integrated report for %s: %d files in %s (%d provenance, %d paths, %d gaps)",
		snap.Domain, len(written)+1, folder, len(prov), len(inv.Paths), len(cov.Gaps))
	return 0
}
