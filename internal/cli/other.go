package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"osintmap/internal/config"
	"osintmap/internal/diff"
	"osintmap/internal/domain"
	"osintmap/internal/evidence"
	"osintmap/internal/report"
	"osintmap/internal/scan"
	"osintmap/internal/store"
	"osintmap/internal/timeline"
)

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFS("diff", stderr)
	var c common
	c.bind(fs)
	rep := fs.String("report", "txt,html", "report formats: txt, html, pdf, all")
	from := fs.String("from", "", "older scan id (default: the one before --to)")
	to := fs.String("to", "", "newer scan id (default: latest)")
	look := fs.Bool("lookalike", false, "compare look-alike scans instead of full scans")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap diff <domain> [--from ID] [--to ID] [--lookalike]", stderr)
	if !ok {
		return code
	}
	dom, err := domain.Normalize(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	formats, _, err := report.ParseFormats(*rep)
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
	kind := store.KindScan
	if *look {
		kind = store.KindLookalike
	}
	entries, err := st.List(dom, kind)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	newer, err := store.Find(entries, *to)
	if err != nil {
		log.Errorf("%s: %v (run: osintmap scan %s)", dom, err, dom)
		return 1
	}
	var older store.Entry
	if *from != "" {
		if older, err = store.Find(entries, *from); err != nil {
			log.Errorf("%v", err)
			return 1
		}
	} else {
		var found bool
		if older, found = store.Previous(entries, newer); !found {
			log.Resultf("%s: only one stored %s scan (id %s); run it again later to compare", dom, kind, newer.ID)
			return 3 // no comparison possible; distinct from success
		}
	}
	data := &report.Data{Tool: scan.ToolName(), Domain: dom, Kind: "diff", Generated: time.Now(), PrevID: older.ID}
	var total int
	var lines []string
	var diffWarnings []string
	if *look {
		a, err1 := st.LoadLookalike(older)
		b, err2 := st.LoadLookalike(newer)
		if err1 != nil || err2 != nil {
			log.Errorf("loading scans: %v %v", err1, err2)
			return 1
		}
		data.Lookalike = b
		data.LookalikeDiff = diff.Lookalike(a, b)
		total = len(data.LookalikeDiff.Changes)
		for _, ch := range data.LookalikeDiff.Changes {
			lines = append(lines, fmt.Sprintf("%s %s: %s", strings.ToUpper(ch.Kind), ch.Domain, ch.Detail))
		}
	} else {
		a, err1 := st.LoadScan(older)
		b, err2 := st.LoadScan(newer)
		if err1 != nil || err2 != nil {
			log.Errorf("loading scans: %v %v", err1, err2)
			return 1
		}
		data.Diff, diffWarnings = timeline.SafeDiff(a, b)
		for _, w := range diffWarnings {
			log.Warnf("%s", w)
		}
		total = data.Diff.Total()
		lines = data.DiffText()
	}
	folder, err := report.NewFolder(cfg.ReportsDir, dom, newer.Time.Local(), "-diff")
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	if _, err := report.Write(folder, data, formats, nil); err != nil {
		log.Errorf("writing reports: %v", err)
		return 1
	}
	log.Resultf("%s: %s between %s and %s -> %s", dom, plural(total, "change", "changes"), older.ID, newer.ID, folder)
	limit := 20
	if log.Level() == 2 {
		limit = len(lines)
	}
	for i, l := range lines {
		if i >= limit {
			log.Detailf("... %d more (see the report, or use --verbose)", len(lines)-limit)
			break
		}
		log.Detailf("%s", l)
	}
	return 0
}

func cmdReport(args []string, stdout, stderr io.Writer) int {
	fs := newFS("report", stderr)
	var c common
	c.bind(fs)
	rep := fs.String("report", "txt,html", "report formats: txt, html, pdf, all")
	fs.StringVar(rep, "format", "txt,html", "alias for --report")
	id := fs.String("scan", "", "scan id to render (default: latest)")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap report <domain> [--scan ID] [--format txt,html,pdf]", stderr)
	if !ok {
		return code
	}
	dom, err := domain.Normalize(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	formats, unsupported, err := report.ParseFormats(*rep)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	for _, u := range unsupported {
		log.Warnf("%s export is not available", u)
	}
	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	entries, _ := st.List(dom, store.KindScan)
	e, err := store.Find(entries, *id)
	if err != nil {
		log.Errorf("%s: %v (run: osintmap scan %s)", dom, err, dom)
		return 1
	}
	snap, err := st.LoadScan(e)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	data := &report.Data{Tool: scan.ToolName(), Domain: dom, Kind: "scan", Generated: time.Now(), Snapshot: snap, Lookalike: snap.Lookalikes}
	if prev, ok := store.Previous(entries, e); ok {
		if ps, err := st.LoadScan(prev); err == nil {
			data.Diff, data.PrevID = diff.Scan(ps, snap), prev.ID
		}
	} else {
		data.Diff = diff.Scan(nil, snap)
	}
	folder, err := report.NewFolder(cfg.ReportsDir, dom, time.Now(), "-rerender")
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	files, err := report.Write(folder, data, formats, nil)
	if err != nil {
		log.Errorf("writing reports: %v", err)
		return 1
	}
	log.Resultf("%s: re-rendered scan %s -> %s", dom, e.ID, folder)
	for _, f := range files {
		log.Detailf("report: %s", filepath.Join(folder, f))
	}
	return 0
}

func cmdHistory(args []string, stdout, stderr io.Writer) int {
	fs := newFS("history", stderr)
	var c common
	c.bind(fs)
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap history <domain>", stderr)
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
	scans, _ := st.List(dom, store.KindScan)
	looks, _ := st.List(dom, store.KindLookalike)
	if len(scans)+len(looks) == 0 {
		log.Resultf("%s: no stored scans yet (run: osintmap scan %s)", dom, dom)
		return 0
	}
	log.Resultf("%s: %d scans, %d look-alike scans", dom, len(scans), len(looks))
	for _, e := range scans {
		extra := ""
		if s, err := st.LoadScan(e); err == nil {
			sm := report.Summarize(s)
			extra = fmt.Sprintf("%d hosts (%d alive), %d high / %d medium findings", sm.Hosts, sm.Alive, sm.High, sm.Medium)
		}
		fmt.Fprintf(stdout, "  scan       %-20s %s  %s\n", e.ID, e.Time.Local().Format("2006-01-02 15:04"), extra)
	}
	for _, e := range looks {
		extra := ""
		if l, err := st.LoadLookalike(e); err == nil {
			extra = fmt.Sprintf("%d registered of %d checked", l.Registered, l.Checked)
		}
		fmt.Fprintf(stdout, "  lookalike  %-20s %s  %s\n", e.ID, e.Time.Local().Format("2006-01-02 15:04"), extra)
	}
	return 0
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFS("verify", stderr)
	var c common
	c.bind(fs)
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap verify <report-folder>", stderr)
	if !ok {
		return code
	}
	_, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	res, err := evidence.Verify(pos[0])
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	// Evidence-grade check: SHA-256 sums plus the custody chain, artifact
	// registry and expected case files. Legacy folders without a chain remain
	// verifiable and are reported as "not applicable".
	caseReport, caseErr := evidence.VerifyCase(pos[0])
	if caseErr == nil {
		fmt.Fprintf(stdout, "  integrity: %s (trust %d/100)\n", caseReport.Health, caseReport.TrustScore)
		for _, issue := range caseReport.ChainIssues {
			fmt.Fprintf(stdout, "  BROKEN CHAIN  %s\n", issue)
		}
	}
	if res.Clean() {
		log.Resultf("%s: all %d files match SHA256SUMS.txt (untouched since the report was written)", pos[0], len(res.OK))
		if caseErr == nil && !caseReport.Clean() {
			log.Errorf("%s: evidence integrity check failed", pos[0])
			return 1
		}
		return 0
	}
	log.Errorf("%s: INTEGRITY CHECK FAILED", pos[0])
	for _, f := range res.Modified {
		fmt.Fprintf(stdout, "  MODIFIED  %s\n", f)
	}
	for _, f := range res.Missing {
		fmt.Fprintf(stdout, "  MISSING   %s\n", f)
	}
	for _, f := range res.Extra {
		fmt.Fprintf(stdout, "  EXTRA     %s (not listed in SHA256SUMS.txt)\n", f)
	}
	return 1
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := newFS("init", stderr)
	path := fs.String("config", "osintmap.json", "where to write the config file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := config.WriteSample(*path); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "[+] wrote %s - edit it to change sources, workers, DNS server, folders\n", *path)
	return 0
}
