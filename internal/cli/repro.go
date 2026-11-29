package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"osintmap/internal/repro"
	"osintmap/internal/store"
)

// cmdReplay is the Phase 10 manifest/verification command. It never performs
// new collection; --mode only changes the documented reproducibility claims.
func cmdReplay(args []string, stdout, stderr io.Writer) int {
	fs := newFS("replay", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	mode := fs.String("mode", string(repro.ModeReplay), "historical-replay | offline-analysis | new-live-collection")
	writeDir := fs.String("write", "", "write manifest.json to this directory")
	force := fs.Bool("force", false, "overwrite an existing manifest.json")
	pos, code, ok := parseOrExit(fs, args, 1,
		"osintmap replay <domain> [--scan ID] [--mode MODE] [--write DIR] [--format txt|json]", stderr)
	if !ok {
		return code
	}
	if !checkFormat(*format, stderr) {
		return 2
	}
	m := repro.Mode(*mode)
	desc := repro.DescribeMode(m)
	if desc.Reproducible == "unknown" {
		fmt.Fprintln(stderr, "error: --mode must be historical-replay, offline-analysis or new-live-collection")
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
	man, err := repro.Build(snap, repro.BuildOptions{ScanID: entry.ID, Config: cfg,
		GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Now: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	refs := man.EvidenceRefs
	ver := repro.Verify(man, refs, cfg)
	if *writeDir != "" {
		manifestPath := filepath.Join(*writeDir, "manifest.json")
		if _, err := os.Stat(manifestPath); err == nil && !*force {
			fmt.Fprintf(stderr, "error: %s already exists; re-run with --force to overwrite\n", manifestPath)
			return 2
		}
		if err := repro.Write(*writeDir, man); err != nil {
			log.Errorf("%v", err)
			return 1
		}
	}
	out := struct {
		Scan         string                `json:"scan"`
		Manifest     repro.Manifest        `json:"manifest"`
		Mode         repro.ModeDescription `json:"mode"`
		Verification repro.Verification    `json:"verification"`
	}{entry.ID, man, desc, ver}
	if *format == "json" {
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	log.Resultf("%s: manifest %s, verification=%v, mode=%s", snap.Domain, shortHash(man.IntegrityHash), ver.OK, m)
	fmt.Fprintf(stdout, "TOOL: %s\nTARGET: %s\nSCAN: %s\n", man.ToolVersion, man.Target, entry.ID)
	fmt.Fprintf(stdout, "COLLECTION: %s -> %s\n", fmtTimeCLI(man.CollectionStart), fmtTimeCLI(man.CollectionEnd))
	fmt.Fprintf(stdout, "ANALYSIS: %s  SCORING: %s  REPORT: %s\n", man.AnalysisVersion, man.ScoringVersion, man.ReportVersion)
	fmt.Fprintf(stdout, "EVIDENCE: %d references, %d sources\n", len(man.EvidenceRefs), len(man.SourceStatus))
	fmt.Fprintf(stdout, "REPRODUCIBLE: %s\nNOT REPRODUCIBLE: %s\n", desc.Reproducible, desc.NotReproducible)
	fmt.Fprintf(stdout, "EXPLANATION: %s\n", desc.Explanation)
	for _, chk := range ver.Checks {
		fmt.Fprintf(stdout, "  [%s] %s: %s\n", boolMark(chk.OK), chk.Name, chk.Detail)
	}
	if *writeDir != "" {
		fmt.Fprintf(stdout, "MANIFEST WRITTEN: %s\n", *writeDir)
	}
	return 0
}

// cmdCompare compares two stored investigations using their manifests.
func cmdCompare(args []string, stdout, stderr io.Writer) int {
	fs := newFS("compare", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	from := fs.String("from", "", "older scan ID (default: previous)")
	to := fs.String("to", "", "newer scan ID (default: latest)")
	pos, code, ok := parseOrExit(fs, args, 1,
		"osintmap compare <domain> [--from ID] [--to ID] [--format txt|json]", stderr)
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
	newer, err := store.Find(entries, *to)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	older, err := store.Find(entries, *from)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	if older.ID == newer.ID && *from == "" && len(entries) > 1 {
		older = entries[len(entries)-2]
	}
	a, err := st.LoadScan(older)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	b, err := st.LoadScan(newer)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	ma, err := repro.Build(a, repro.BuildOptions{ScanID: older.ID, Config: cfg,
		Now: func() time.Time { return a.StartedAt }})
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	mb, err := repro.Build(b, repro.BuildOptions{ScanID: newer.ID, Config: cfg,
		Now: func() time.Time { return b.StartedAt }})
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	cmp := repro.Compare(ma, mb, a.Findings, b.Findings)
	out := struct {
		From       string           `json:"from"`
		To         string           `json:"to"`
		Comparison repro.Comparison `json:"comparison"`
	}{older.ID, newer.ID, cmp}
	if *format == "json" {
		body, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(body))
		return 0
	}
	log.Resultf("%s: compared %s -> %s (%d difference(s), reproducible=%v)",
		dom, older.ID, newer.ID, len(cmp.Differences), cmp.Reproducible)
	for _, d := range cmp.Differences {
		fmt.Fprintf(stdout, "  %s/%s: %s -> %s (%s)\n", d.Kind, d.Field, d.Old, d.New, d.Explanation)
	}
	for _, n := range cmp.Notes {
		fmt.Fprintf(stdout, "  NOTE: %s\n", n)
	}
	if len(cmp.Differences) == 0 && len(cmp.Notes) == 0 {
		fmt.Fprintln(stdout, "  No reproducible differences detected in the compared fields.")
	}
	return 0
}

func boolMark(ok bool) string {
	if ok {
		return "OK"
	}
	return "!!"
}

func fmtTimeCLI(t time.Time) string {
	if t.IsZero() {
		return "n/a"
	}
	return t.UTC().Format(time.RFC3339)
}
