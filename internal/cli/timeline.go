package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"osintmap/internal/model"
	"osintmap/internal/store"
	"osintmap/internal/timeline"
)

// cmdTimeline renders historical observations and an investigation timeline
// from stored snapshots. It is read-only and fully offline.
func cmdTimeline(args []string, stdout, stderr io.Writer) int {
	fs := newFS("timeline", stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap timeline <domain> [--format txt|json]", stderr)
	if !ok {
		return code
	}
	if *format != "txt" && *format != "json" {
		fmt.Fprintln(stderr, "error: --format must be txt or json")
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
	var snaps []*model.Snapshot
	for _, e := range entries {
		s, err := st.LoadScan(e)
		if err != nil {
			log.Warnf("skipping %s: %v", e.ID, err)
			continue
		}
		snaps = append(snaps, s)
	}
	observations := timeline.BuildObservations(snaps)
	events := timeline.BuildTimeline(snaps)

	if *format == "json" {
		b, err := json.MarshalIndent(struct {
			Domain       string                 `json:"domain"`
			Observations []timeline.Observation `json:"observations"`
			Events       []timeline.Event       `json:"events"`
		}{dom, observations, events}, "", "  ")
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}

	log.Resultf("%s: %d snapshots, %d observations, %d timeline events", dom, len(snaps), len(observations), len(events))
	fmt.Fprintln(stdout, "OBSERVATIONS")
	for _, o := range observations {
		fmt.Fprintf(stdout, "  %-11s %-40s %-10s first=%s last=%s seen=%d\n", o.Type, o.Entity, o.Status,
			o.FirstSeen.Format("2006-01-02T15:04Z"), o.LastSeen.Format("2006-01-02T15:04Z"), o.Count)
	}
	fmt.Fprintln(stdout, "TIMELINE")
	for _, e := range events {
		mark := ""
		if e.CollectionIssue {
			mark = " [collection issue]"
		}
		fmt.Fprintf(stdout, "  %s  %-20s %-40s %s%s\n", e.ObservedAt.Format("2006-01-02T15:04Z"),
			e.Type, e.Entity, e.Explanation, mark)
	}
	return 0
}
