package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"osintmap/internal/model"
	"osintmap/internal/sources"
)

func buildSourceRegistry(snap *model.Snapshot, at time.Time) *sources.Registry {
	r := sources.NewRegistry()
	if snap == nil {
		return r
	}
	for _, s := range snap.Sources {
		spec, ok := sources.DefaultSpec(s.Name)
		if !ok {
			spec = sources.Spec{ID: s.Name, Provider: s.Name, Category: sources.CategorySnapshot,
				DataType: "collected records", CollectionMethod: "passive collection",
				KnownLimitations: []string{"no built-in provider profile; status derived from the stored snapshot"}}
		}
		_ = r.Register(spec)
		_ = r.RecordOutcome(s.Name, sources.OutcomeFromSourceResult(s, at))
	}
	// Registration and DNS are collection paths too; record them when the
	// snapshot shows they produced output or an explicit error.
	if snap.Apex.RDAP != nil || snap.Apex.RDAPError != "" {
		spec, _ := sources.DefaultSpec("rdap")
		_ = r.Register(spec)
		out := sources.Outcome{At: at, Status: "ok", Records: 1}
		if snap.Apex.RDAPError != "" {
			out, out.Status, out.Error = sources.Outcome{At: at, Status: "failed"}, "failed", snap.Apex.RDAPError
		}
		_ = r.RecordOutcome("rdap", out)
	}
	if len(snap.Apex.NS) > 0 || snap.Apex.NSFailed {
		spec, _ := sources.DefaultSpec("dns")
		_ = r.Register(spec)
		out := sources.Outcome{At: at, Records: len(snap.Apex.NS), Status: "ok"}
		if snap.Apex.NSFailed {
			out, out.Status, out.Error = sources.Outcome{At: at, Status: "failed"}, "failed", "NS lookup failed"
		}
		_ = r.RecordOutcome("dns", out)
	}
	return r
}

func sourceObservations(snap *model.Snapshot, at time.Time) []sources.Observation {
	if snap == nil {
		return nil
	}
	var out []sources.Observation
	for _, s := range snap.Sources {
		o := sources.Observation{Field: "collection:records", Entity: snap.Domain, Source: s.Name,
			Value: strconv.Itoa(s.Count), ObservedAt: at, CollectedAt: at, Available: s.Error == "",
			Failure: s.Error}
		if len(s.Evidence) > 0 {
			o.EvidenceID = s.Evidence[0]
		}
		if s.Error != "" {
			o.Value = ""
		}
		out = append(out, o)
	}
	if snap.Apex.RDAP != nil && snap.Apex.RDAP.Registrar != "" {
		out = append(out, sources.Observation{Field: "registration.registrar", Entity: snap.Domain,
			Source: "rdap", Value: snap.Apex.RDAP.Registrar, ObservedAt: at, CollectedAt: at, Available: true})
	}
	if len(snap.Apex.NS) > 0 {
		ns := append([]string{}, snap.Apex.NS...)
		sort.Strings(ns)
		out = append(out, sources.Observation{Field: "dns.ns", Entity: snap.Domain,
			Source: "dns", Value: strings.Join(ns, ","), ObservedAt: at, CollectedAt: at, Available: true})
	}
	return out
}

const sourcesUsage = `osintmap sources reliability <domain> [--scan ID] [--format txt|json]
osintmap sources conflicts <domain>  [--scan ID] [--format txt|json]
osintmap sources status <domain>     [--scan ID] [--format txt|json]`

// cmdSources is the Phase 7 command group. It is offline: it reads status
// recorded in a stored snapshot, it does not contact providers.
func cmdSources(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage:", sourcesUsage)
		return 2
	}
	sub := "reliability"
	var rest []string
	switch args[0] {
	case "reliability", "conflicts", "status":
		sub, rest = args[0], args[1:]
	default:
		rest = args
	}
	fs := newFS("sources "+sub, stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	pos, code, ok := parseOrExit(fs, rest, 1, "osintmap sources "+sub+" <domain> [--scan ID] [--format txt|json]", stderr)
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
	now := time.Now().UTC()
	registry := buildSourceRegistry(snap, snap.StartedAt)
	records := registry.All()
	reliabilities := registry.EvaluateAll(now)
	conflicts := sources.Detect(sourceObservations(snap, snap.StartedAt), now)

	if *format == "json" {
		out := struct {
			Scan          string                 `json:"scan"`
			Records       []sources.SourceRecord `json:"sources"`
			Reliability   []sources.Reliability  `json:"reliability"`
			Disagreements []sources.Disagreement `json:"disagreements,omitempty"`
		}{Scan: entry.ID, Records: records, Reliability: reliabilities}
		if sub == "conflicts" {
			out.Disagreements = conflicts
		}
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}

	switch sub {
	case "conflicts":
		log.Resultf("%s: %d source disagreement(s) (scan %s)", snap.Domain, len(conflicts), entry.ID)
		if len(conflicts) == 0 {
			fmt.Fprintln(stdout, "No source disagreements recorded. Absence of a disagreement is not proof of agreement.")
		}
		fmt.Fprint(stdout, sources.RenderTXT(records, reliabilities, conflicts))
	case "status":
		log.Resultf("%s: %d source(s) (scan %s)", snap.Domain, len(records), entry.ID)
		for _, rec := range records {
			fmt.Fprintf(stdout, "  %-16s status=%-12s attempts=%d successes=%d failures=%d\n",
				rec.Spec.ID, rec.LastStatus, rec.TotalAttempts, rec.TotalSuccesses, rec.ConsecutiveFailures)
			for _, lim := range rec.Spec.KnownLimitations {
				fmt.Fprintf(stdout, "      limitation: %s\n", lim)
			}
		}
	default:
		log.Resultf("%s: %d source reliability assessment(s) (scan %s)", snap.Domain, len(reliabilities), entry.ID)
		fmt.Fprint(stdout, sources.RenderTXT(records, reliabilities, nil))
	}
	return 0
}
