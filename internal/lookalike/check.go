package lookalike

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/evidence"
	"osintmap/internal/logger"
	"osintmap/internal/model"
)

type Deps struct {
	DNS      *collect.DNS
	HTTP     *collect.HTTP // only needed with CertChecks
	Log      *logger.Logger
	Evidence *evidence.Log
	CrtBase  string // test override
	Workers  int
	Tool     string
	Now      func() time.Time
}

type Options struct {
	Domain     string
	Techniques []string
	Max        int
	CertChecks bool
	OwnNS      []string // target's own name servers / IPs, to flag defensive registrations
	OwnIPs     []string
}

func overlaps(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, y := range b {
		if set[y] {
			return true
		}
	}
	return false
}

// classifyOwnership decides whether a registered look-alike is probably a
// defensive registration of the target. A single shared name server or IP is
// NOT enough: CDNs, DNS hosts and shared hosting put unrelated customers on the
// same addresses, and treating them as "owned" would hide a real impersonation.
// Owned requires either a name server inside the target's own zone, or two
// independent signals (shared NS AND shared IP). Anything weaker is reported
// as shared infrastructure and the candidate is still scored normally.
func classifyOwnership(target string, ns, ips, ownNS, ownIPs []string) (owned bool, basis []string) {
	suffix := "." + target
	for _, n := range ns {
		if strings.HasSuffix(n, suffix) && contains(ownNS, n) {
			return true, []string{"uses the target's own name server " + n}
		}
	}
	nsHit, ipHit := overlaps(ns, ownNS), overlaps(ips, ownIPs)
	switch {
	case nsHit && ipHit:
		return true, []string{"shares name servers with the target", "shares IP addresses with the target"}
	case nsHit:
		return false, []string{"shares name servers with the target (could be a common DNS provider): not treated as owned"}
	case ipHit:
		return false, []string{"shares an IP address with the target (could be a CDN or shared host): not treated as owned"}
	}
	return false, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Run generates candidates and checks them against DNS (and optionally CT logs).
func Run(ctx context.Context, d Deps, o Options) (*model.LookalikeScan, error) {
	now := d.Now
	if now == nil {
		now = time.Now
	}
	scan := &model.LookalikeScan{Version: model.SnapshotVersion, Tool: d.Tool, Domain: o.Domain, StartedAt: now().UTC(), CertChecks: o.CertChecks}

	// Resolve the target itself so we can recognise infrastructure we own.
	if len(o.OwnNS) == 0 && len(o.OwnIPs) == 0 {
		reg, _ := d.DNS.Registration(ctx, o.Domain)
		o.OwnNS, o.OwnIPs = reg.NS, append(reg.A, reg.AAAA...)
	}

	// Control probe: a name that cannot exist must NOT resolve. If it does, the
	// resolver rewrites NXDOMAIN (some ISPs do) and registration results are suspect.
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	if rec, _ := d.DNS.Host(ctx, "osintmap-control-"+hex.EncodeToString(b)+".invalid"); len(rec.IPs()) > 0 {
		scan.ResolverRewritesNXDOMAIN = true
		d.Log.Warnf("your DNS resolver answers for names that cannot exist (NXDOMAIN rewriting): look-alike 'registered' results are unreliable; set dns_server in the config")
	}

	cands := Generate(o.Domain, o.Techniques, o.Max)
	scan.Generated = len(cands)
	d.Log.Infof("Checking %d look-alike candidates for %s (DNS)", len(cands), o.Domain)

	results := make([]model.LookalikeCandidate, len(cands))
	collect.ForEach(ctx, d.Workers, len(cands), func(i int) {
		c := cands[i]
		reg, evID := d.DNS.Registration(ctx, c.Domain)
		r := model.LookalikeCandidate{
			Domain: c.Domain, Unicode: c.Unicode, Technique: c.Technique,
			A: reg.A, AAAA: reg.AAAA, NS: reg.NS, MX: reg.MX, DNSErrors: reg.Errors,
			Registered: len(reg.NS)+len(reg.A)+len(reg.AAAA)+len(reg.MX) > 0,
			Evidence:   []string{evID},
		}
		if r.Registered {
			r.LikelyOwned, r.OwnershipBasis = classifyOwnership(o.Domain, reg.NS, append(append([]string{}, reg.A...), reg.AAAA...), o.OwnNS, o.OwnIPs)
		}
		results[i] = r
		if r.Registered {
			d.Log.Verbosef("registered: %s (%s)", c.Domain, c.Technique)
		}
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	certNotes := map[int]string{} // Score() rebuilds Notes, so these are re-attached afterwards
	// Optional Certificate Transparency check for registered, live-looking candidates.
	if o.CertChecks && d.HTTP != nil {
		var idx []int
		for i, r := range results {
			if r.Registered && !r.LikelyOwned && (len(r.A)+len(r.AAAA) > 0 || len(r.MX) > 0) {
				idx = append(idx, i)
			}
		}
		d.Log.Infof("Checking certificate history for %d registered candidates (rate limited)", len(idx))
		prev := d.HTTP.MinGap
		if prev < time.Second {
			d.HTTP.SetGap(time.Second) // be gentle with crt.sh
		}
		for _, i := range idx {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			count, latest, id, err := collect.CertHistory(ctx, d.HTTP, d.CrtBase, results[i].Domain)
			if id != "" {
				results[i].Evidence = append(results[i].Evidence, id)
			}
			if err != nil {
				certNotes[i] = "certificate lookup failed: " + err.Error()
				continue
			}
			results[i].CertCount = count
			if !latest.IsZero() {
				t := latest
				results[i].LatestCert = &t
			}
		}
		d.HTTP.SetGap(prev)
	}

	errCount := 0
	for i := range results {
		Score(&results[i], now())
		results[i].Notes = append(results[i].Notes, results[i].OwnershipBasis...)
		if scan.ResolverRewritesNXDOMAIN && results[i].Registered {
			results[i].Notes = append(results[i].Notes, "UNRELIABLE: the DNS resolver rewrites NXDOMAIN answers")
		}
		if n := certNotes[i]; n != "" {
			results[i].Notes = append(results[i].Notes, n)
		}
		if results[i].DNSErrors > 0 {
			errCount++
		}
		if results[i].Registered {
			scan.Registered++
		}
	}
	if len(results) > 0 && errCount*100/len(results) > 30 {
		d.Log.Warnf("%d of %d DNS checks had errors; results may be incomplete (try dns_server in the config)", errCount, len(results))
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Registered != results[j].Registered {
			return results[i].Registered
		}
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return results[i].Domain < results[j].Domain
	})
	scan.Candidates = results
	scan.Checked = len(results)
	scan.FinishedAt = now().UTC()
	scan.Evidence = d.Evidence.Items()
	return scan, nil
}

// Display returns the human-readable name (Unicode when relevant).
func Display(c model.LookalikeCandidate) string {
	if c.Unicode != "" {
		return c.Unicode + " (" + c.Domain + ")"
	}
	return c.Domain
}
