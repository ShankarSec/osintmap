package cli

import (
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
	"time"

	"osintmap/internal/diff"
	"osintmap/internal/domain"
	"osintmap/internal/model"
	"osintmap/internal/report"
	"osintmap/internal/score"
	"osintmap/internal/store"
)

// TrendRow is one stored scan in the history of a domain.
type TrendRow struct {
	Time              time.Time
	ID                string
	Risk              int
	Hosts, Alive      int
	High, Medium, Low int
	Changes           int  // changes versus the previous stored scan
	HasChanges        bool // false for the oldest scan (nothing to compare with)
	Partial           bool // collection was incomplete: compare with care
}

// BuildTrend turns stored scans (any order) into rows, oldest first. Changes
// are computed against the previous scan in time. Scans without a stored risk
// score (written before scoring existed) are scored on the fly.
func BuildTrend(entries []store.Entry, snaps []*model.Snapshot) []TrendRow {
	type pair struct {
		e store.Entry
		s *model.Snapshot
	}
	ps := make([]pair, 0, len(entries))
	for i := range entries {
		if snaps[i] != nil {
			ps = append(ps, pair{entries[i], snaps[i]})
		}
	}
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].e.Time.Before(ps[j].e.Time) })
	rows := make([]TrendRow, 0, len(ps))
	for i, p := range ps {
		s := p.s
		risk := s.Risk
		if risk == nil {
			risk = score.Compute(s)
		}
		sm := report.Summarize(s)
		r := TrendRow{Time: p.e.Time, ID: p.e.ID, Risk: risk.Overall, Hosts: sm.Hosts, Alive: sm.Alive,
			High: sm.High, Medium: sm.Medium, Low: sm.Low, Partial: sm.SourcesFailed > 0 || sm.SourcesPartial > 0}
		if i > 0 {
			r.Changes, r.HasChanges = diff.Scan(ps[i-1].s, s).Total(), true
		}
		rows = append(rows, r)
	}
	return rows
}

func trendWhen(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

// WriteTrendTable prints newest scan first.
func WriteTrendTable(w io.Writer, rows []TrendRow) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "DATE\tRISK\tHOSTS\tALIVE\tHIGH\tMED\tLOW\tCHANGES\tNOTE")
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		ch, note := "-", ""
		if r.HasChanges {
			ch = fmt.Sprint(r.Changes)
		}
		if r.Partial {
			note = "incomplete collection"
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n", trendWhen(r.Time), r.Risk, r.Hosts, r.Alive, r.High, r.Medium, r.Low, ch, note)
	}
	tw.Flush()
}

// WriteTrendCSV writes every row, oldest first, with a header.
func WriteTrendCSV(w io.Writer, rows []TrendRow) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"date", "scan_id", "risk", "hosts", "alive", "high", "medium", "low", "changes", "incomplete"})
	for _, r := range rows {
		ch := ""
		if r.HasChanges {
			ch = fmt.Sprint(r.Changes)
		}
		_ = cw.Write([]string{report.CSVSafe(r.Time.UTC().Format(time.RFC3339)), report.CSVSafe(r.ID), fmt.Sprint(r.Risk),
			fmt.Sprint(r.Hosts), fmt.Sprint(r.Alive), fmt.Sprint(r.High), fmt.Sprint(r.Medium),
			fmt.Sprint(r.Low), report.CSVSafe(ch), fmt.Sprint(r.Partial)})
	}
	cw.Flush()
	return cw.Error()
}

func cmdTrend(args []string, stdout, stderr io.Writer) int {
	fs := newFS("trend", stderr)
	var c common
	c.bind(fs)
	asCSV := fs.Bool("csv", false, "write CSV (oldest first) instead of a table")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap trend <domain> [--csv]", stderr)
	if !ok {
		return code
	}
	dom, err := domain.Normalize(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	entries, err := st.List(dom, store.KindScan)
	if err != nil {
		log.Errorf("cannot list stored scans: %v", err)
		return 1
	}
	if len(entries) == 0 {
		fmt.Fprintf(stderr, "%s: no stored scans yet (run: osintmap scan %s)\n", dom, dom)
		return 3 // distinct from success so automation can detect "no data"
	}
	snaps := make([]*model.Snapshot, len(entries))
	skipped := 0
	for i, e := range entries {
		if s, err := st.LoadScan(e); err == nil {
			snaps[i] = s
		} else {
			skipped++
		}
	}
	if skipped > 0 {
		fmt.Fprintf(stderr, "warning: %d stored scan(s) could not be read and are not shown\n", skipped)
	}
	rows := BuildTrend(entries, snaps)
	if *asCSV {
		if err := WriteTrendCSV(stdout, rows); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		return 0
	}
	WriteTrendTable(stdout, rows)
	return 0
}
