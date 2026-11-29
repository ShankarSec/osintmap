package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
	"osintmap/internal/priority"
	"osintmap/internal/relation"
	"osintmap/internal/sources"
)

func priorityItemsFromSnapshot(snap *model.Snapshot, now time.Time) []priority.Item {
	if snap == nil {
		return nil
	}
	prov := evidence.FromSnapshot(snap)
	quality := map[string]float64{}
	for _, p := range prov {
		quality[p.ID] = evidence.EvaluateQuality(prov, p, now).Overall
	}
	registry := buildSourceRegistry(snap, snap.StartedAt)
	reliabilities := registry.EvaluateAll(now)
	relByName := map[string]float64{}
	for _, r := range reliabilities {
		relByName[r.SourceID] = r.Score
	}
	observations := sourceObservations(snap, snap.StartedAt)
	conflicts := sources.Detect(observations, now)
	conflictCount := 0
	for _, d := range conflicts {
		conflictCount += len(d.Sources)
	}
	fresh := 1.0
	ref := snap.FinishedAt
	if ref.IsZero() {
		ref = snap.StartedAt
	}
	if !ref.IsZero() {
		age := now.Sub(ref)
		switch {
		case age <= 7*24*time.Hour:
			fresh = 1
		case age <= 30*24*time.Hour:
			fresh = 0.7
		case age <= 90*24*time.Hour:
			fresh = 0.4
		default:
			fresh = 0.1
		}
	}
	confidenceValue := func(s string) float64 {
		switch strings.ToLower(s) {
		case "high":
			return 1
		case "medium":
			return 0.6
		case "low":
			return 0.3
		}
		return 0.4
	}
	impactValue := func(s string) float64 {
		switch strings.ToLower(s) {
		case model.SevHigh:
			return 1
		case model.SevMedium:
			return 0.7
		case model.SevLow:
			return 0.4
		}
		return 0.2
	}
	avgEvidence := func(ids []string, fallback float64) (float64, int) {
		sum, n := 0.0, 0
		for _, id := range ids {
			if q, ok := quality[id]; ok {
				sum += q
				n++
			}
		}
		if n == 0 {
			return fallback, 0
		}
		return sum / float64(n), n
	}
	avgReliability := func() float64 {
		if len(reliabilities) == 0 {
			return 0.4
		}
		sum := 0.0
		for _, r := range reliabilities {
			sum += r.Score
		}
		return sum / float64(len(reliabilities))
	}
	var out []priority.Item
	for i, f := range snap.Findings {
		ev, n := avgEvidence(f.Evidence, 0.3)
		missing := 0
		if n == 0 {
			missing++
		}
		if f.Recommendation == "" {
			missing++
		}
		corr := 0.0
		if n > 1 {
			corr = 0.8
		} else if n == 1 {
			corr = 0.4
		}
		out = append(out, priority.Item{ID: fmt.Sprintf("FIND-%03d", i+1), Target: snap.Domain,
			Entity: f.Asset, Kind: "finding:" + f.Category, EvidenceStrength: ev,
			SourceReliability: avgReliability(), Confidence: confidenceValue(f.Confidence),
			Freshness: fresh, Corroboration: corr, Impact: impactValue(f.Severity),
			Conflicts: conflictCount, MissingInfo: missing, Cost: 0.3,
			Options: []string{"review-stored-evidence", "compare-history"}})
	}
	weakRels := relation.Build(snap, relation.Options{Now: func() time.Time { return now }})
	for i, r := range weakRels {
		if r.Confidence != "low" && r.Observed {
			continue
		}
		ev, n := avgEvidence(r.Evidence, 0.4)
		missing := 0
		if n == 0 {
			missing++
		}
		corr := 0.2
		if len(r.Sources) > 1 {
			corr = 0.8
		}
		out = append(out, priority.Item{ID: fmt.Sprintf("REL-%03d", i+1), Target: snap.Domain,
			Entity: r.DestEntity, Kind: "relationship:" + r.Type, EvidenceStrength: ev,
			SourceReliability: avgReliability(), Confidence: confidenceValue(r.Confidence),
			Freshness: fresh, Corroboration: corr, Impact: 0.5,
			Conflicts: conflictCount, MissingInfo: missing, Cost: 0.4,
			Options: []string{"verify-public-dns", "compare-history"}})
	}
	for i, src := range snap.Sources {
		if src.Error == "" && !src.Partial {
			continue
		}
		out = append(out, priority.Item{ID: fmt.Sprintf("SRC-%03d", i+1), Target: snap.Domain,
			Entity: src.Name, Kind: "source-failure", EvidenceStrength: 0.3,
			SourceReliability: relByName[src.Name], Confidence: 0.2, Freshness: fresh,
			Corroboration: 0, Impact: 0.3, Conflicts: 0, MissingInfo: 1, Cost: 0.2,
			Options: []string{"review-source-status"}})
	}
	if len(out) == 0 {
		out = append(out, priority.Item{ID: "GEN-001", Target: snap.Domain, Entity: snap.Domain,
			Kind: "general", EvidenceStrength: 0.4, SourceReliability: avgReliability(),
			Confidence: 0.4, Freshness: fresh, Corroboration: 0.2, Impact: 0.3,
			MissingInfo: 1, Cost: 0.2, Options: []string{"compare-history"}})
	}
	return out
}

// cmdPrioritize is the Phase 9 command. It is offline and read-only except for
// optional analyst decisions, which are stored separately from results.
func cmdPrioritize(args []string, stdout, stderr io.Writer) int {
	fs := newFS("prioritize", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	scanID := fs.String("scan", "", "stored scan ID (default: latest)")
	accept := fs.String("accept", "", "recommendation ID to accept")
	dismiss := fs.String("dismiss", "", "recommendation ID to dismiss")
	complete := fs.String("complete", "", "recommendation ID to mark complete")
	reason := fs.String("reason", "", "reason for dismissing (required with --dismiss)")
	note := fs.String("note", "", "analyst note for the decision")
	pos, code, ok := parseOrExit(fs, args, 1,
		"osintmap prioritize <domain> [--scan ID] [--accept REC-ID | --dismiss REC-ID --reason TEXT | --complete REC-ID] [--format txt|json]", stderr)
	if !ok {
		return code
	}
	if !checkFormat(*format, stderr) {
		return 2
	}
	actions := 0
	for _, v := range []string{*accept, *dismiss, *complete} {
		if v != "" {
			actions++
		}
	}
	if actions > 1 || (*dismiss != "" && *reason == "") {
		fmt.Fprintln(stderr, "error: choose one of --accept/--dismiss/--complete; --dismiss requires --reason")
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
	items := priorityItemsFromSnapshot(snap, now)
	scores := priority.Evaluate(items, priority.Options{Now: func() time.Time { return now }})
	recs := priority.Recommend(scores, items, now)
	decisionStore := priority.DecisionStore{Dir: filepath.Join(cfg.DataDir, "decisions")}
	if actions == 1 {
		id, status := "", ""
		switch {
		case *accept != "":
			id, status = *accept, "accepted"
		case *dismiss != "":
			id, status = *dismiss, "dismissed"
		case *complete != "":
			id, status = *complete, "completed"
		}
		found := false
		for _, r := range recs {
			if r.ID == id {
				found = true
			}
		}
		if !found {
			log.Errorf("recommendation %q not found for this investigation", id)
			return 1
		}
		if err := decisionStore.Apply(priority.Decision{RecommendationID: id, Status: status,
			Note: *note, DismissReason: *reason}); err != nil {
			log.Errorf("%v", err)
			return 1
		}
		log.Resultf("recorded decision '%s' for %s (scores unchanged)", status, id)
	}
	decisions, err := decisionStore.List()
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	annotated := priority.ApplyDecisions(recs, decisions)
	out := struct {
		Scan            string                             `json:"scan"`
		Scores          []priority.Score                   `json:"scores"`
		Recommendations []priority.AnnotatedRecommendation `json:"recommendations"`
		Caveat          string                             `json:"caveat"`
	}{entry.ID, scores, annotated,
		"Priority is a relative, explainable ranking of next steps, not proof of malicious activity."}
	if *format == "json" {
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	log.Resultf("%s: %d prioritized item(s), %d passive recommendation(s)", snap.Domain, len(scores), len(recs))
	for _, s := range scores {
		fmt.Fprintf(stdout, "  %.2f %-18s %s (%s)\n", s.Value, s.Level, s.ID, s.Entity)
	}
	fmt.Fprintln(stdout, "RECOMMENDATIONS (PASSIVE)")
	for _, a := range annotated {
		r := a.Recommendation
		status := "no decision"
		if a.Decision != nil {
			status = a.Decision.Status
		}
		fmt.Fprintf(stdout, "  %s %-28s priority=%.2f status=%s\n", r.ID, r.Type, r.Priority, status)
		fmt.Fprintf(stdout, "      %s\n      action: %s\n", r.Title, r.PassiveAction)
	}
	fmt.Fprintf(stdout, "NOTE: %s\n", out.Caveat)
	return 0
}
