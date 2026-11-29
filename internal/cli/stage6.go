package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"osintmap/internal/correlate"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"osintmap/internal/analyze"
	"osintmap/internal/auth"
	"osintmap/internal/collect"
	"osintmap/internal/diff"
	"osintmap/internal/domain"
	"osintmap/internal/email"
	"osintmap/internal/leaks"
	"osintmap/internal/model"
	"osintmap/internal/rbac"
	"osintmap/internal/report"
	"osintmap/internal/scan"
	"osintmap/internal/score"
	"osintmap/internal/store"
	"osintmap/internal/web"
)

// readEmailList parses "a@x.com,b@x.com" or a file name with one address per line.
func readEmailList(spec string) []string {
	if spec == "" {
		return nil
	}
	if b, err := os.ReadFile(spec); err == nil {
		spec = strings.ReplaceAll(string(b), "\n", ",")
	}
	return splitCSV(spec)
}

func cmdLeaks(args []string, stdout, stderr io.Writer) int {
	fs := newFS("leaks", stderr)
	var c common
	c.bind(fs)
	rep := fs.String("report", "txt,html,pdf", "report formats: txt, html, pdf, all")
	id := fs.String("scan", "", "scan id to enrich (default: latest)")
	emails := fs.String("emails", "", "extra e-mail addresses to check (comma list or file, one per line)")
	provs := fs.String("providers", "", "leak providers: hudsonrock,proxynova,local,hibp (default from config)")
	noCache := fs.Bool("no-cache", false, "ignore cached provider results")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap leaks <domain> [--scan ID] [--emails list] [--providers a,b]", stderr)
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
	if *provs != "" {
		cfg.LeakProviders = splitCSV(*provs)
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
	log.Warnf("sending %s to third-party leak APIs (%s); only continue if that is acceptable for this domain", dom, strings.Join(cfg.LeakProviders, ", "))
	ctx, stop := signalContext()
	defer stop()
	h, _, ev := scan.NewClients(cfg, nil, *noCache, false)
	ev.Seed(snap.Evidence)
	provList, err := leaks.NewProviders(cfg.LeakProviders, h, ev, cfg.APIKeys["hibp"], cfg.LeaksFile, leaks.BaseURLs{})
	if err != nil {
		log.Errorf("%v", err)
		return 2
	}
	r := &leaks.Runner{Providers: provList, CacheDir: filepath.Join(cfg.DataDir, "cache"), CacheTTL: time.Duration(cfg.CacheTTLMin) * time.Minute,
		Gap: time.Duration(cfg.RateLimitMs) * time.Millisecond, Timeout: time.Duration(cfg.TimeoutSec) * time.Second, Evidence: ev}
	if *noCache {
		r.CacheTTL = 0
	}
	snap.Leaks = r.Run(ctx, leaks.BuildTarget(snap, readEmailList(*emails)))
	if ctx.Err() != nil {
		log.Errorf("interrupted, nothing was saved")
		return 130
	}
	// replace old leak findings, keep the rest, recompute risk
	var kept []model.Finding
	for _, f := range snap.Findings {
		if f.Category != "leaks" {
			kept = append(kept, f)
		}
	}
	snap.Findings = kept
	snap.Evidence = ev.Items()
	snap.Findings = analyze.Findings(snap, time.Now())
	snap.Risk = score.Compute(snap)
	snap.Correlations = correlate.Run(snap)
	snap.Options["leaks"] = "true"
	if err := st.UpdateScan(e, snap); err != nil {
		log.Errorf("saving scan: %v", err)
		return 1
	}

	data := &report.Data{Tool: scan.ToolName(), Domain: dom, Kind: "scan", Generated: time.Now(), Snapshot: snap, Lookalike: snap.Lookalikes}
	if prev, ok := store.Previous(entries, e); ok {
		if ps, err := st.LoadScan(prev); err == nil {
			data.Diff, data.PrevID = diff.Scan(ps, snap), prev.ID
		}
	}
	folder, err := report.NewFolder(cfg.ReportsDir, dom, time.Now(), "-leaks")
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	if _, err := report.Write(folder, data, formats, nil); err != nil {
		log.Errorf("writing reports: %v", err)
		return 1
	}
	hi, me, lo := leaks.Summary(snap.Leaks)
	log.Resultf("%s: %d leak match(es) (%d high, %d medium, %d low), domain risk %d/100 (%s) -> %s",
		dom, len(snap.Leaks.Matches), hi, me, lo, snap.Risk.Overall, snap.Risk.Level, folder)
	for _, p := range snap.Leaks.Providers {
		log.Detailf("provider %-11s %-12s %d match(es) %s", p.Name, p.Status, p.Matches, p.Error)
	}
	return 0
}

func cmdEmail(args []string, stdout, stderr io.Writer) int {
	fs := newFS("email", stderr)
	var c common
	c.bind(fs)
	recursive := fs.Bool("recursive", false, "descend into sub-folders")
	minScore := fs.Int("min-score", 0, "only include e-mails scoring at least this (0-100) in the output")
	maxAtt := fs.Int("max-attachment-mb", 0, "do not hash attachments above this size (default from config: 25)")
	noDNS := fs.Bool("no-dkim-dns", false, "do not look up DKIM public keys in DNS (no DKIM verification)")
	protect := fs.String("protect", "", "extra domains to watch for look-alike senders, comma separated")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap email <file.eml|folder> [--recursive] [--workers N] [--min-score N]", stderr)
	if !ok {
		return code
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if *minScore < 0 || *minScore > 100 {
		fmt.Fprintln(stderr, "error: --min-score must be between 0 and 100")
		return 2
	}
	workers := c.workers
	if workers <= 0 {
		workers = 8
	}
	if *maxAtt <= 0 {
		*maxAtt = cfg.MaxAttachmentMB
	}
	paths, err := email.FindEML(pos[0], *recursive)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	if len(paths) == 0 {
		log.Errorf("no .eml files found in %s (use --recursive to include sub-folders)", pos[0])
		return 1
	}
	opts := email.Options{
		MaxAttachmentBytes: int64(*maxAtt) << 20,
		Detector:           email.NewDetectorWithProfiles(append(cfg.ProtectedDomains, splitCSV(*protect)...), cfg.ProtectedBrands, cfg.BrandProfiles),
	}
	if !*noDNS {
		res := collect.NewResolver(cfg.DNSServer, time.Duration(cfg.TimeoutSec)*time.Second)
		opts.DKIMLookup = dkimLookup(res, time.Duration(cfg.TimeoutSec)*time.Second)
		// Sprint 23: activate the previously dormant independent SPF/DMARC
		// evaluation on the same DNS-enabled path. It is additive and bounded
		// by auth.DefaultTimeout/RFC 7208 limits; --no-dkim-dns keeps the
		// analysis fully offline.
		opts.AuthResolver = authResolver(cfg.DNSServer, time.Duration(cfg.TimeoutSec)*time.Second)
	}
	ctx, stop := signalContext()
	defer stop()
	log.Infof("Analysing %d e-mail(s) with %d workers (attachments are hashed from a stream, never opened)", len(paths), workers)
	start := time.Now()
	results := email.AnalyzeAll(ctx, paths, workers, opts, func(done, total int) {
		if done%25 == 0 || done == total {
			log.Verbosef("%d/%d analysed", done, total)
		}
	})
	if ctx.Err() != nil {
		log.Errorf("interrupted, nothing was saved")
		return 130
	}
	b := &email.Bundle{Tool: scan.ToolName(), Generated: time.Now(), Input: filepath.Base(filepath.Clean(pos[0])), MinScore: *minScore,
		All: results, Campaigns: email.Cluster(results)}
	dir, err := email.WriteBundle(cfg.ReportsDir, b)
	if err != nil {
		log.Errorf("writing e-mail reports: %v", err)
		return 1
	}
	clean, susp, phish, errs := b.Counts()
	log.Resultf("%d e-mail(s): %d high-risk phishing, %d suspicious, %d clean, %d errors; %s -> %s",
		len(results), phish, susp, clean, errs, plural(len(b.Campaigns), "campaign", "campaigns"), dir)
	shown := 0
	for _, r := range b.Shown() {
		if r.Error != "" || shown >= 10 {
			continue
		}
		shown++
		log.Detailf("%3d  %-18s %s  %s", r.Score, r.Verdict, r.From, r.Subject)
	}
	log.Detailf("scanned in %s | verify: osintmap verify \"%s\"", time.Since(start).Round(time.Millisecond), dir)
	return 0
}

// dkimLookup resolves "<selector>._domainkey.<domain>" TXT records.
// authResolver builds the injectable DNS resolver for independent SPF/DMARC
// evaluation. It honours the configured DNS server and timeout, and pins the
// pure-Go resolver so large TXT records behave consistently across platforms.
func authResolver(server string, timeout time.Duration) auth.Resolver {
	if timeout <= 0 {
		timeout = auth.DefaultTimeout
	}
	r := &net.Resolver{PreferGo: true}
	if server != "" {
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
		}
		dialer := net.Dialer{Timeout: timeout}
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, server)
		}
	}
	return auth.DNSResolver{R: r}
}

func dkimLookup(res collect.Resolver, timeout time.Duration) email.KeyLookup {
	return func(ctx context.Context, name string) ([]string, error) {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		txt, err := res.LookupTXT(cctx, name)
		if err != nil {
			var nf interface{ Timeout() bool }
			if errors.As(err, &nf) && nf.Timeout() {
				return nil, err
			}
			if strings.Contains(err.Error(), "no such host") || strings.Contains(err.Error(), "not found") {
				return nil, nil // NXDOMAIN: no key published
			}
			return nil, err
		}
		return txt, nil
	}
}

func cmdUI(args []string, stdout, stderr io.Writer) int {
	fs := newFS("ui", stderr)
	var c common
	c.bind(fs)
	port := fs.Int("port", 0, "port to listen on (127.0.0.1 only; default from config: 8787)")
	noOpen := fs.Bool("no-open", false, "do not open a browser, only print the URL")
	_, code, ok := parseOrExit(fs, args, 0, "osintmap ui [--port N] [--no-open]", stderr)
	if !ok {
		return code
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if *port == 0 {
		*port = cfg.UIPort
	}
	if *port < 0 || *port > 65535 {
		fmt.Fprintln(stderr, "error: invalid port")
		return 2
	}
	st, err := openStore(cfg, log)
	if err != nil {
		log.Errorf("%v", err)
		return 1
	}
	ln, err := web.ListenLocal(*port)
	if err != nil {
		log.Errorf("cannot listen on 127.0.0.1:%d: %v (try --port)", *port, err)
		return 1
	}
	srv := &web.Server{Store: st, ReportsDir: cfg.ReportsDir, Role: rbac.NormalizeRole(cfg.UIRole), Cfg: cfg}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	url := "http://" + ln.Addr().String() + "/"
	log.Resultf("osintmap UI: %s (local only, read-only; Ctrl+C to stop)", url)
	if !*noOpen {
		openBrowser(url)
	}
	ctx, stop := signalContext()
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Errorf("%v", err)
		return 1
	}
	return 0
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start() // best effort: the URL is printed anyway
}
