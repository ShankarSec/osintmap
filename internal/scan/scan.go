// Package scan runs the whole passive collection pipeline for one domain.
package scan

import (
	"context"
	"errors"
	"fmt"
	"osintmap/internal/correlate"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"osintmap/internal/analyze"
	"osintmap/internal/collect"
	"osintmap/internal/config"
	"osintmap/internal/leaks"
	"osintmap/internal/logger"
	"osintmap/internal/lookalike"
	"osintmap/internal/model"
	"osintmap/internal/product"
	"osintmap/internal/score"
)

// Commit is stamped at release time together with product.Version:
//
//	go build -ldflags "-X osintmap/internal/product.Version=1.0.0 -X osintmap/internal/scan.Commit=$(git rev-parse --short HEAD)"
var Commit = ""

// ToolName is recorded in every snapshot, report and evidence log. It uses
// product.Version so that the version printed by the CLI, shown in the
// dashboard and embedded in artefacts can never drift apart.
func ToolName() string {
	if Commit == "" { // fall back to the VCS revision Go embeds in "go build" binaries
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, kv := range bi.Settings {
				if kv.Key == "vcs.revision" && len(kv.Value) >= 7 {
					Commit = kv.Value[:7]
				}
			}
		}
	}
	if Commit != "" {
		return product.Full + " (" + Commit + ")"
	}
	return product.Full
}

type Env struct {
	Cfg      config.Config
	Log      *logger.Logger
	Resolver collect.Resolver // nil -> system / configured resolver
	Sources  []collect.Source // nil -> built from Options.Sources
	RDAPBase string           // test override
	CrtBase  string           // test override
	DoHBase  string           // test override
	LeakBase leaks.BaseURLs   // test override
	Now      func() time.Time
}

type Options struct {
	Domain         string
	Sources        []string
	Probe          bool
	NoConfirm      bool // skip DoH confirmation of takeover candidates (sends the CNAME target to a DoH resolver)
	ProbeLimit     int
	Lookalikes     bool
	LookalikeMax   int
	LookalikeCerts bool
	NoCache        bool
	NoHealthCheck  bool // skip the start-of-scan resolver health check (one TXT query for microsoft.com)
	SaveRaw        bool
	IPIntel        bool     // enrich observed public IPs with PTR/IP-RDAP/ASN (opt-in provider traffic)
	Leaks          bool     // correlate with public exposure data (sends the domain to third-party APIs)
	LeakEmails     []string // extra addresses to check
}

type Result struct {
	Snapshot *model.Snapshot
	Raw      map[string][]byte
}

func addUnique(list []string, vals ...string) []string {
	for _, v := range vals {
		if v == "" {
			continue
		}
		found := false
		for _, x := range list {
			if x == v {
				found = true
				break
			}
		}
		if !found {
			list = append(list, v)
		}
	}
	return list
}

// Run executes the pipeline. Network problems with individual sources are
// recorded in the snapshot and never abort the scan.
func Run(ctx context.Context, env Env, opts Options) (*Result, error) {
	cfg, log := env.Cfg, env.Log
	now := env.Now
	if now == nil {
		now = time.Now
	}
	domain := opts.Domain

	h, dns, ev := NewClients(cfg, env.Resolver, opts.NoCache, opts.SaveRaw)
	timeout := time.Duration(cfg.TimeoutSec) * time.Second

	sources := env.Sources
	if sources == nil {
		var err error
		if sources, err = collect.NewSources(opts.Sources); err != nil {
			return nil, err
		}
	}

	snap := &model.Snapshot{
		Version: model.SnapshotVersion, Tool: ToolName(), Domain: domain, StartedAt: now().UTC(),
		Options: map[string]string{
			"sources": strings.Join(opts.Sources, ","), "probe": fmt.Sprint(opts.Probe),
			"lookalikes": fmt.Sprint(opts.Lookalikes), "leaks": fmt.Sprint(opts.Leaks),
		},
	}

	if env.Resolver == nil && !opts.NoHealthCheck { // injected (fake) resolvers are never probed
		checkResolver(ctx, cfg, dns, snap, log)
	}

	// ---- 1. passive sources (concurrent: they hit different hosts) ----------
	log.Infof("Querying %d passive sources for %s", len(sources), domain)
	type srcOut struct {
		res   model.SourceResult
		found []collect.Found
	}
	outs := make([]srcOut, len(sources))
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Add(1)
		go func(i int, s collect.Source) {
			defer wg.Done()
			start := time.Now()
			found, ids, err := s.Fetch(ctx, h, domain)
			r := model.SourceResult{Name: s.Name(), Count: len(found), Evidence: ids, DurationMs: time.Since(start).Milliseconds()}
			var pe *collect.PartialError
			var se *collect.StatusError
			switch {
			case errors.As(err, &pe):
				r.Partial, r.PartialReason = true, pe.Reason
			case errors.As(err, &se) && se.RateLimited:
				// A rate-limited source is not a dead source. Preserve the
				// distinct final state so reports can explain the gap.
				r.Partial = true
				r.PartialReason = "rate limited (HTTP 429 after bounded retries)"
			case err != nil:
				r.Error = err.Error()
			}
			outs[i] = srcOut{res: r, found: found}
		}(i, s)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	assets := map[string]*model.Asset{}
	get := func(name string) *model.Asset {
		a := assets[name]
		if a == nil {
			typ := "subdomain"
			if name == domain {
				typ = "apex"
			}
			a = &model.Asset{Name: name, Type: typ}
			assets[name] = a
		}
		return a
	}
	get(domain)
	failed := 0
	for _, o := range outs {
		snap.Sources = append(snap.Sources, o.res)
		if o.res.Error != "" {
			failed++
			log.Warnf("source %s failed: %s", o.res.Name, o.res.Error)
		} else if o.res.Partial {
			log.Warnf("source %s returned PARTIAL data (%d names): %s", o.res.Name, o.res.Count, o.res.PartialReason)
		} else {
			log.Infof("  %-12s %d names", o.res.Name, o.res.Count)
		}
		for _, f := range o.found {
			a := get(f.Name)
			a.Sources = addUnique(a.Sources, o.res.Name)
			a.Evidence = addUnique(a.Evidence, o.res.Evidence...)
			a.PassiveIPs = addUnique(a.PassiveIPs, f.IPs...)
			if f.CertCount > 0 || !f.FirstSeen.IsZero() || !f.LatestNotAfter.IsZero() {
				if a.CT == nil {
					a.CT = &model.CTSummary{}
				}
				if f.CertCount > a.CT.CertCount {
					a.CT.CertCount = f.CertCount
				}
				if !f.FirstSeen.IsZero() && (a.CT.FirstSeen == nil || f.FirstSeen.Before(*a.CT.FirstSeen)) {
					t := f.FirstSeen
					a.CT.FirstSeen = &t
				}
				if !f.LatestNotAfter.IsZero() && (a.CT.LatestNotAfter == nil || f.LatestNotAfter.After(*a.CT.LatestNotAfter)) {
					t := f.LatestNotAfter
					a.CT.LatestNotAfter = &t
					a.CT.LatestIssuer = f.Issuer
				}
			}
		}
	}
	if failed == len(sources) {
		log.Warnf("every passive source failed: only the root domain will be analysed (check your connection or try other --sources)")
	}

	// ---- 2. apex DNS, wildcard test and RDAP in parallel -------------------
	log.Infof("Collecting DNS, wildcard and registration data")
	var apex model.Apex
	var wildIPs []string
	var wildEv string
	var wildFailed bool
	var rdap *model.RDAP
	var rdapID string
	var rdapErr error
	var wg2 sync.WaitGroup
	wg2.Add(3)
	go func() { defer wg2.Done(); apex = dns.Apex(ctx, domain) }()
	go func() { defer wg2.Done(); wildIPs, wildEv, wildFailed = dns.Wildcard(ctx, domain) }()
	go func() {
		defer wg2.Done()
		rdap, rdapID, rdapErr = collect.RDAP{Base: env.RDAPBase}.Lookup(ctx, h, domain)
	}()
	wg2.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	apex.Wildcard = len(wildIPs) > 0
	apex.WildcardIPs = wildIPs
	apex.Evidence = addUnique(apex.Evidence, wildEv, rdapID)
	apex.WildcardUnknown = wildFailed && len(wildIPs) == 0
	if rdapErr != nil {
		apex.RDAPError = rdapErr.Error()
		log.Warnf("RDAP lookup failed: %v", rdapErr)
	} else {
		apex.RDAP = rdap
	}
	if apex.Wildcard {
		log.Warnf("wildcard DNS detected (%s): hosts resolving only to these IPs are flagged", strings.Join(wildIPs, ", "))
	}
	snap.Apex = apex

	// ---- 3. resolve every discovered host ------------------------------------
	names := make([]string, 0, len(assets))
	for n := range assets {
		names = append(names, n)
	}
	sort.Strings(names)
	log.Infof("Resolving %d hosts (%d workers)", len(names), cfg.Workers)
	wild := map[string]bool{}
	for _, ip := range wildIPs {
		wild[ip] = true
	}
	collect.ForEach(ctx, cfg.Workers, len(names), func(i int) {
		a := assets[names[i]]
		rec, id := dns.Host(ctx, a.Name)
		a.DNS = rec
		a.Evidence = addUnique(a.Evidence, id)
		a.Alive = len(rec.IPs()) > 0
		if a.Alive && len(wild) > 0 && a.Name != domain {
			all := true
			for _, ip := range rec.IPs() {
				if !wild[ip] {
					all = false
				}
			}
			a.WildcardMatch = all
		}
		if rec.CNAME != "" {
			if prov, _, ok := collect.ProviderForCNAME(rec.CNAME); ok {
				a.Hints = addUnique(a.Hints, prov)
			}
			if _, sig, ok := collect.ProviderSignal(rec.CNAME); ok && sig == collect.SignalNX &&
				rec.Status == "nxdomain" && len(rec.IPs()) == 0 && !opts.NoConfirm {
				st, cid := collect.ConfirmNXDOMAIN(ctx, h, env.DoHBase, rec.CNAME)
				a.DNS.CNAMEStatus = st
				a.Evidence = addUnique(a.Evidence, cid)
			}
		}
		log.Verbosef("%-40s %s %s", a.Name, rec.Status, strings.Join(rec.IPs(), ","))
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !assets[domain].Alive && len(apex.NS) == 0 {
		log.Warnf("%s has no DNS records: check the spelling, your connection, or set dns_server in the config", domain)
	}

	// ---- 4. optional active probe (opt-in) ----------------------------------
	if opts.Probe {
		var live []string
		for _, n := range names {
			if assets[n].Alive {
				live = append(live, n)
			}
		}
		sort.SliceStable(live, func(i, j int) bool { return probeRank(live[i], domain) < probeRank(live[j], domain) })
		limit := opts.ProbeLimit
		if limit <= 0 {
			limit = 100
		}
		if len(live) > limit {
			log.Warnf("probing only the first %d of %d live hosts (--probe-limit)", limit, len(live))
			live = live[:limit]
		}
		log.Infof("Probing %d live hosts over HTTP(S): one request per scheme, no crawling", len(live))
		collect.ForEach(ctx, cfg.Workers, len(live), func(i int) {
			a := assets[live[i]]
			w, ids := collect.Probe(ctx, a.Name, timeout, cfg.UserAgent, ev)
			a.Web = w
			a.Evidence = addUnique(a.Evidence, ids...)
			log.Verbosef("probe %-35s status=%d tech=%s", a.Name, w.Status, strings.Join(w.Tech, ","))
		})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	// ---- 5. assemble, analyse ------------------------------------------------
	snap.Assets = make([]model.Asset, 0, len(names))
	snap.Assets = append(snap.Assets, *assets[domain])
	for _, n := range names {
		if n != domain {
			snap.Assets = append(snap.Assets, *assets[n])
		}
	}

	// ---- 6. optional look-alike module --------------------------------------
	if opts.Lookalikes {
		var ownIPs []string
		ownIPs = append(ownIPs, assets[domain].DNS.IPs()...)
		l, err := lookalike.Run(ctx, lookalike.Deps{
			DNS: dns, HTTP: h, Log: log, Evidence: ev, CrtBase: env.CrtBase,
			Workers: cfg.Workers, Tool: ToolName(), Now: now,
		}, lookalike.Options{
			Domain: domain, Max: opts.LookalikeMax, CertChecks: opts.LookalikeCerts,
			OwnNS: apex.NS, OwnIPs: ownIPs,
		})
		if err != nil {
			return nil, err
		}
		l.Evidence = nil // evidence lives in the main snapshot
		snap.Lookalikes = l
	}

	// ---- 7. optional leak correlation (Stage 6) ------------------------------
	if opts.Leaks {
		provs, err := leaks.NewProviders(cfg.LeakProviders, h, ev, cfg.APIKeys["hibp"], cfg.LeaksFile, env.LeakBase)
		if err != nil {
			return nil, err
		}
		log.Infof("Correlating with %d leak/exposure providers", len(provs))
		r := &leaks.Runner{Providers: provs, CacheDir: filepath.Join(cfg.DataDir, "cache"),
			CacheTTL: time.Duration(cfg.CacheTTLMin) * time.Minute, Gap: time.Duration(cfg.RateLimitMs) * time.Millisecond,
			Timeout: timeout, Evidence: ev, Now: now}
		snap.Leaks = r.Run(ctx, leaks.BuildTarget(snap, opts.LeakEmails))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		for _, p := range snap.Leaks.Providers {
			switch p.Status {
			case "ok":
				log.Infof("  %-12s %d match(es)", p.Name, p.Matches)
			case "skipped":
				log.Verbosef("leak provider %s skipped: %s", p.Name, p.Error)
			default:
				log.Warnf("leak provider %s: %s (%s)", p.Name, p.Status, p.Error)
			}
		}
	}

	snap.Evidence = ev.Items()
	snap.Findings = analyze.Findings(snap, now())
	if opts.IPIntel {
		snap.Findings = append(snap.Findings, ipIntelFindings(ctx, snap, cfg, timeout, h, log, now())...)
	}
	snap.Risk = score.Compute(snap)
	snap.Correlations = correlate.Run(snap)
	snap.FinishedAt = now().UTC()
	return &Result{Snapshot: snap, Raw: ev.Raw()}, nil
}

func probeRank(name, domain string) int {
	switch {
	case name == domain:
		return 0
	case name == "www."+domain:
		return 1
	}
	return 2
}
