package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"osintmap/internal/config"
	"osintmap/internal/evidence"
	"osintmap/internal/logger"
	"osintmap/internal/model"
	"osintmap/internal/store"
)

// loadScanForIntel resolves a stored scan by domain and optional ID prefix.
// It is shared by the Phase 5–11 offline commands so they all use the same
// store, migration and error semantics.
func loadScanForIntel(dom, scanID string, cfg config.Config, log *logger.Logger) (*model.Snapshot, store.Entry, error) {
	st, err := openStore(cfg, log)
	if err != nil {
		return nil, store.Entry{}, err
	}
	entries, err := st.List(dom, store.KindScan)
	if err != nil {
		return nil, store.Entry{}, err
	}
	entry, err := store.Find(entries, scanID)
	if err != nil {
		return nil, store.Entry{}, err
	}
	snap, err := st.LoadScan(entry)
	if err != nil {
		return nil, store.Entry{}, err
	}
	return snap, entry, nil
}

const evidenceUsage = `osintmap evidence <domain> [flags]
osintmap evidence show <domain> [flags]
osintmap evidence export <domain> <file> [flags]
osintmap evidence verify <file> [--format json|txt]
osintmap evidence lineage <domain> [flags]
osintmap evidence quality <domain> [--id EVIDENCE-ID] [flags]`

// cmdEvidence is the Phase 5 provenance command group. All operations are
// offline and read-only except export, which writes a local evidence bundle.
func cmdEvidence(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage:", evidenceUsage)
		return 2
	}
	switch args[0] {
	case "show":
		return cmdEvidenceShow(args[1:], stdout, stderr)
	case "export":
		return cmdEvidenceExport(args[1:], stdout, stderr)
	case "verify":
		return cmdEvidenceVerify(args[1:], stdout, stderr)
	case "lineage":
		return cmdEvidenceLineage(args[1:], stdout, stderr)
	case "quality":
		return cmdEvidenceQuality(args[1:], stdout, stderr)
	default:
		return cmdEvidenceShow(args, stdout, stderr)
	}
}

func normalizedDomain(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func checkFormat(format string, stderr io.Writer) bool {
	if format != "txt" && format != "json" {
		fmt.Fprintln(stderr, "error: --format must be txt or json")
		return false
	}
	return true
}

func cmdEvidenceShow(args []string, stdout, stderr io.Writer) int {
	fs := newFS("evidence show", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap evidence show <domain> [--scan ID] [--format txt|json]", stderr)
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
	snap, entry, err := loadScanForIntel(normalizedDomain(pos[0]), *scanID, cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	items := evidence.FromSnapshot(snap)
	if *format == "json" {
		b, err := json.MarshalIndent(struct {
			Scan       string                `json:"scan"`
			Summary    string                `json:"summary"`
			Provenance []evidence.Provenance `json:"provenance"`
		}{entry.ID, evidence.Summarize(items), items}, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	log.Resultf("%s: %d provenance records (scan %s)", snap.Domain, len(items), entry.ID)
	fmt.Fprint(stdout, evidence.Summarize(items))
	for _, p := range items {
		fmt.Fprintf(stdout, "  %s [%s] %s/%s source=%s status=%s hash=%s\n",
			p.ID, p.Class, p.Category, p.Subject, p.SourceName, p.Status, shortHash(p.IntegrityHash))
	}
	return 0
}

func cmdEvidenceExport(args []string, stdout, stderr io.Writer) int {
	fs := newFS("evidence export", stderr)
	var c common
	c.bind(fs)
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	force := fs.Bool("force", false, "overwrite an existing export file")
	pos, code, ok := parseOrExit(fs, args, 2, "osintmap evidence export <domain> <file> [--scan ID] [--force]", stderr)
	if !ok {
		return code
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	snap, _, err := loadScanForIntel(normalizedDomain(pos[0]), *scanID, cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	items := evidence.FromSnapshot(snap)
	if _, err := os.Stat(pos[1]); err == nil && !*force {
		fmt.Fprintf(stderr, "error: %s already exists; re-run with --force to overwrite\n", pos[1])
		return 2
	}
	if err := evidence.Export(pos[1], items, time.Now().UTC()); err != nil {
		log.Errorf("%v", err)
		return 1
	}
	log.Resultf("exported %d provenance records to %s", len(items), pos[1])
	return 0
}

func cmdEvidenceVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFS("evidence verify", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap evidence verify <file> [--format txt|json]", stderr)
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
	_ = cfg
	items, man, err := evidence.Import(pos[0])
	if err != nil {
		if *format == "json" {
			b, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
			fmt.Fprintln(stdout, string(b))
		} else {
			log.Errorf("evidence verification failed: %v", err)
		}
		return 1
	}
	if *format == "json" {
		b, _ := json.Marshal(map[string]any{"ok": true, "records": len(items), "manifest_hash": man.Hash})
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	log.Resultf("evidence bundle verified: %d records, manifest %s", len(items), shortHash(man.Hash))
	return 0
}

func cmdEvidenceLineage(args []string, stdout, stderr io.Writer) int {
	fs := newFS("evidence lineage", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap evidence lineage <domain> [--scan ID] [--format txt|json]", stderr)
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
	snap, _, err := loadScanForIntel(normalizedDomain(pos[0]), *scanID, cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	lin := evidence.BuildLineage(evidence.FromSnapshot(snap))
	if *format == "json" {
		b, err := json.MarshalIndent(lin, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	log.Resultf("%s: %d nodes, %d edges, %d roots, %d cycles", snap.Domain,
		len(lin.Nodes), len(lin.Edges), len(lin.Roots), len(lin.Cycles))
	for _, e := range lin.Edges {
		fmt.Fprintf(stdout, "  %s -> %s\n", e.Parent, e.Child)
	}
	for _, c := range lin.Cycles {
		fmt.Fprintf(stdout, "  CYCLE: %s\n", strings.Join(c, " -> "))
	}
	for _, m := range lin.MissingParents {
		fmt.Fprintf(stdout, "  MISSING: %s\n", m)
	}
	return 0
}

func cmdEvidenceQuality(args []string, stdout, stderr io.Writer) int {
	fs := newFS("evidence quality", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	id := fs.String("id", "", "evaluate only this evidence ID")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap evidence quality <domain> [--id ID] [--scan ID] [--format txt|json]", stderr)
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
	snap, _, err := loadScanForIntel(normalizedDomain(pos[0]), *scanID, cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	items := evidence.FromSnapshot(snap)
	now := time.Now().UTC()
	type qrow struct {
		ID      string                  `json:"id"`
		Quality *evidence.QualityReport `json:"quality"`
	}
	var rows []qrow
	for _, p := range items {
		if *id != "" && p.ID != *id {
			continue
		}
		q := evidence.EvaluateQuality(items, p, now)
		rows = append(rows, qrow{ID: p.ID, Quality: &q})
	}
	if len(rows) == 0 {
		log.Errorf("no matching evidence records")
		return 1
	}
	if *format == "json" {
		b, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	for _, r := range rows {
		fmt.Fprintf(stdout, "%s overall=%.2f independent=%d conflicts=%d\n", r.ID,
			r.Quality.Overall, r.Quality.IndependentSources, r.Quality.ConflictCount)
		for _, d := range r.Quality.Dimensions {
			fmt.Fprintf(stdout, "  %-22s %.2f (weight %.2f): %s\n", d.Name, d.Score, d.Weight, d.Reason)
		}
	}
	return 0
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
