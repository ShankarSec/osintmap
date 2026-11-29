package cli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"osintmap/internal/diff"
	"osintmap/internal/domain"
	"osintmap/internal/lookalike"
	"osintmap/internal/model"
	"osintmap/internal/report"
	"osintmap/internal/scan"
	"osintmap/internal/store"
)

func cmdLookalike(args []string, stdout, stderr io.Writer) int {
	fs := newFS("lookalike", stderr)
	var c common
	c.bind(fs)
	rep := fs.String("report", "txt,html", "report formats: txt, html, pdf, all")
	max := fs.Int("max", 500, "maximum candidates to check (0 = all)")
	certs := fs.Bool("certs", false, "check certificate history of registered look-alikes (slower)")
	tech := fs.String("techniques", "", "comma-separated subset of: "+fmt.Sprint(lookalike.Techniques))
	all := fs.Bool("all", false, "also list unregistered candidates in the report")
	noCache := fs.Bool("no-cache", false, "ignore the local response cache")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap lookalike <domain> [flags]", stderr)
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
		log.Warnf("%s export is not available yet (planned for Stage 8)", u)
	}
	ctx, stop := signalContext()
	defer stop()

	h, dns, ev := scan.NewClients(cfg, nil, *noCache, false)
	l, err := lookalike.Run(ctx, lookalike.Deps{DNS: dns, HTTP: h, Log: log, Evidence: ev, Workers: cfg.Workers, Tool: scan.ToolName()},
		lookalike.Options{Domain: dom, Techniques: splitCSV(*tech), Max: *max, CertChecks: *certs})
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			log.Errorf("interrupted, nothing was saved")
			return 130
		}
		log.Errorf("look-alike check failed: %v", err)
		return 1
	}

	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	entries, _ := st.List(dom, store.KindLookalike)
	var prev *model.LookalikeScan
	if len(entries) > 0 {
		prev, _ = st.LoadLookalike(entries[len(entries)-1])
	}
	entry, err := st.SaveLookalike(l)
	if err != nil {
		log.Errorf("saving: %v", err)
		return 1
	}
	ld := diff.Lookalike(prev, l)
	folder, err := report.NewFolder(cfg.ReportsDir, dom, l.StartedAt.Local(), "-lookalike")
	if err != nil {
		log.Errorf("creating report folder: %v", err)
		return 1
	}
	data := &report.Data{Tool: scan.ToolName(), Domain: dom, Kind: "lookalike", Generated: time.Now(), Lookalike: l, LookalikeDiff: ld, ShowAll: *all}
	files, err := report.Write(folder, data, formats, nil)
	if err != nil {
		log.Errorf("writing reports: %v", err)
		return 1
	}
	ls := report.SummarizeLookalikes(l)
	chg := "first check"
	if prev != nil {
		chg = plural(len(ld.Changes), "change", "changes") + " since last check"
	}
	log.Resultf("%s look-alikes: %d registered of %d checked (%d with MX, %d high risk), %s -> %s",
		dom, ls.Registered, ls.Checked, ls.WithMX, ls.High, chg, folder)
	shown := 0
	for _, cnd := range l.Candidates {
		if !cnd.Registered || cnd.Level == "none" || shown >= 8 {
			continue
		}
		extra := ""
		if len(cnd.MX) > 0 {
			extra += " MX"
		}
		if cnd.FreshCert {
			extra += " fresh-cert"
		}
		log.Detailf("%-6s %3d  %-40s %s%s", upperLevel(cnd.Level), cnd.Score, lookalike.Display(cnd), cnd.Technique, extra)
		shown++
	}
	for _, ch := range ld.Changes {
		if prev != nil {
			log.Detailf("CHANGE %s: %s", ch.Domain, ch.Detail)
		}
	}
	for _, f := range files {
		log.Detailf("report: %s", filepath.Join(folder, f))
	}
	log.Detailf("saved as look-alike scan %s", entry.ID)
	return 0
}

func upperLevel(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 32
		}
	}
	return string(b)
}
