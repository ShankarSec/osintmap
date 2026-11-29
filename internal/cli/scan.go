package cli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"osintmap/internal/diff"
	"osintmap/internal/domain"
	"osintmap/internal/leaks"
	"osintmap/internal/model"
	"osintmap/internal/report"
	"osintmap/internal/scan"
	"osintmap/internal/store"
)

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := newFS("scan", stderr)
	var c common
	c.bind(fs)
	rep := fs.String("report", "txt,html", "report formats: txt, html, pdf, all")
	leakOn := fs.Bool("leaks", false, "correlate with public leak/exposure providers (sends the domain to third-party APIs)")
	leakEmails := fs.String("emails", "", "extra e-mail addresses to check for leaks (comma list or file)")
	sources := fs.String("sources", "", "passive sources: crtsh,certspotter,otx,hackertarget (default from config)")
	probe := fs.Bool("probe", false, "also fetch each live host's front page (contacts the target!)")
	probeLimit := fs.Int("probe-limit", 100, "maximum hosts to probe")
	look := fs.Bool("lookalikes", false, "also check look-alike domains")
	lmax := fs.Int("lookalike-max", 500, "maximum look-alike candidates (0 = all)")
	lcerts := fs.Bool("lookalike-certs", false, "check certificate history of registered look-alikes")
	raw := fs.Bool("save-raw", false, "save raw source responses into the report folder")
	noConfirm := fs.Bool("no-confirm", false, "do not confirm takeover candidates via DNS-over-HTTPS (keeps CNAME targets off third-party resolvers; findings stay unconfirmed)")
	noCache := fs.Bool("no-cache", false, "ignore the local response cache")
	noHealth := fs.Bool("no-healthcheck", false, "skip the start-of-scan DNS resolver health check")
	ipIntel := fs.Bool("ipintel", false, "enrich observed public IPs (reverse DNS, IP RDAP, RIPEstat ASN)")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap scan <domain> [flags]", stderr)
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
		log.Warnf("%s export is not available; writing the other formats", u)
	}
	srcNames := cfg.Sources
	if *sources != "" {
		srcNames = splitCSV(*sources)
	}
	if *probe {
		log.Warnf("--probe sends HTTP(S) requests to %s and its sub-domains: only continue if you own it or have permission", dom)
	}
	ctx, stop := signalContext()
	defer stop()

	start := time.Now()
	res, err := scan.Run(ctx, scan.Env{Cfg: cfg, Log: log}, scan.Options{
		Domain: dom, Sources: srcNames, Probe: *probe, ProbeLimit: *probeLimit,
		Leaks: *leakOn, LeakEmails: readEmailList(*leakEmails), Lookalikes: *look, LookalikeMax: *lmax, LookalikeCerts: *lcerts, NoCache: *noCache, NoHealthCheck: *noHealth, NoConfirm: *noConfirm, SaveRaw: *raw, IPIntel: *ipIntel,
	})
	if err != nil {
		if errors.Is(err, ctx.Err()) && ctx.Err() != nil {
			log.Errorf("interrupted, nothing was saved")
			return 130
		}
		log.Errorf("scan failed: %v", err)
		return 1
	}
	snap := res.Snapshot

	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	entries, err := st.List(dom, store.KindScan)
	if err != nil {
		log.Errorf("reading history: %v", err)
		return 1
	}
	var prevSnap *model.Snapshot
	prevID := ""
	for i := len(entries) - 1; i >= 0; i-- { // newest readable scan is the baseline
		if p, err := st.LoadScan(entries[i]); err != nil {
			log.Warnf("could not read previous scan %s (%v); trying an older one", entries[i].ID, err)
		} else {
			prevSnap, prevID = p, entries[i].ID
			break
		}
	}
	entry, err := st.SaveScan(snap)
	if err != nil {
		log.Errorf("saving scan: %v", err)
		return 1
	}
	d := diff.Scan(prevSnap, snap)

	data := &report.Data{Tool: scan.ToolName(), Domain: dom, Kind: "scan", Generated: time.Now(), Snapshot: snap, PrevID: prevID, Diff: d}
	if snap.Lookalikes != nil {
		lentries, _ := st.List(dom, store.KindLookalike)
		var prevL *model.LookalikeScan
		if len(lentries) > 0 {
			prevL, _ = st.LoadLookalike(lentries[len(lentries)-1])
		}
		if _, err := st.SaveLookalike(snap.Lookalikes); err != nil {
			log.Warnf("saving look-alike history: %v", err)
		}
		data.Lookalike = snap.Lookalikes
		data.LookalikeDiff = diff.Lookalike(prevL, snap.Lookalikes)
	}
	folder, err := report.NewFolder(cfg.ReportsDir, dom, snap.StartedAt.Local(), "")
	if err != nil {
		log.Errorf("creating report folder: %v", err)
		return 1
	}
	files, err := report.Write(folder, data, formats, res.Raw)
	if err != nil {
		log.Errorf("writing reports: %v", err)
		return 1
	}

	sm := report.Summarize(snap)
	changes := "first scan"
	if prevSnap != nil {
		changes = plural(d.Total(), "change", "changes") + " since last scan"
	}
	log.Resultf("%s: %s (%d alive), %d high / %d medium findings, %s -> %s",
		dom, plural(sm.Hosts, "host", "hosts"), sm.Alive, sm.High, sm.Medium, changes, folder)
	if snap.Risk != nil {
		if sm.Sources > 0 && sm.SourcesFailed == sm.Sources {
			log.Detailf("risk score N/A (all sources failed — no data collected)")
		} else {
			log.Detailf("risk score %d/100 (%s) | top asset %s (%d)", snap.Risk.Overall, snap.Risk.Level, snap.Risk.TopAsset, snap.Risk.TopScore)
		}
	}
	if snap.Leaks != nil {
		hi, me, lo := leaks.Summary(snap.Leaks)
		log.Detailf("leaks: %d match(es) (%d high, %d medium, %d low)", len(snap.Leaks.Matches), hi, me, lo)
	}
	log.Detailf("%d unique IPs | %d low, %d info findings | scanned in %s", sm.UniqueIPs, sm.Low, sm.Info, time.Since(start).Round(time.Millisecond))
	shown := 0
	for _, f := range snap.Findings {
		if f.Severity == model.SevHigh && shown < 5 {
			log.Detailf("HIGH   %s: %s", f.Asset, f.Title)
			shown++
		}
	}
	if prevSnap != nil && d.Total() > 0 {
		for i, h := range d.NewHosts {
			if i >= 5 {
				log.Detailf("... and %d more new hosts", len(d.NewHosts)-5)
				break
			}
			log.Detailf("NEW    %s", h)
		}
		for i, f := range d.NewFindings {
			if i >= 5 {
				break
			}
			log.Detailf("NEW FINDING [%s] %s: %s", strings.ToUpper(f.Severity), f.Asset, f.Title)
		}
	}
	if l := snap.Lookalikes; l != nil {
		ls := report.SummarizeLookalikes(l)
		log.Detailf("look-alikes: %d registered of %d checked (%d with MX, %d high risk)", ls.Registered, ls.Checked, ls.WithMX, ls.High)
		if data.LookalikeDiff != nil && len(data.LookalikeDiff.Changes) > 0 {
			log.Detailf("look-alike changes since last check: %d", len(data.LookalikeDiff.Changes))
		}
	}
	if d != nil && !d.From.IsZero() {
		log.Detailf("delta: +%d hosts, -%d hosts, +%d findings, -%d resolved", len(d.NewHosts), len(d.RemovedHosts), len(d.NewFindings), len(d.ResolvedFindings))
	}
	for _, f := range files {
		log.Detailf("report: %s", filepath.Join(folder, f))
	}
	log.Detailf("saved as scan id %s | verify: osintmap verify \"%s\"", entry.ID, folder)
	if sm.SourcesPartial > 0 {
		log.Warnf("%d of %d sources returned partial data (see the SOURCES table)", sm.SourcesPartial, sm.Sources)
	}
	if sm.SourcesFailed > 0 {
		log.Warnf("%d of %d sources failed (details in the report); re-run later or choose --sources", sm.SourcesFailed, sm.Sources)
	}
	return 0
}
