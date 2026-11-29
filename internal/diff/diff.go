// Package diff compares two scans (or two look-alike scans) and reports
// what changed: new/removed hosts, IP and DNS changes, new certificates,
// new findings, newly registered look-alike domains, and so on.
package diff

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"osintmap/internal/model"
)

func setDiff(old, cur []string) (added, removed []string) {
	o, c := map[string]bool{}, map[string]bool{}
	for _, x := range old {
		o[x] = true
	}
	for _, x := range cur {
		c[x] = true
	}
	for x := range c {
		if !o[x] {
			added = append(added, x)
		}
	}
	for x := range o {
		if !c[x] {
			removed = append(removed, x)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return
}

func setChange(out *[]model.Change, asset, field string, old, cur []string) {
	a, r := setDiff(old, cur)
	if len(a)+len(r) > 0 {
		*out = append(*out, model.Change{Asset: asset, Field: field, Added: a, Removed: r})
	}
}

func scalarChange(out *[]model.Change, asset, field, old, cur string) {
	if old != cur {
		*out = append(*out, model.Change{Asset: asset, Field: field, Old: old, New: cur})
	}
}

func tstr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format("2006-01-02")
}

// Scan compares prev -> cur. prev may be nil (then everything is "new").
func Scan(prev, cur *model.Snapshot) *model.Diff {
	d := &model.Diff{Domain: cur.Domain, To: cur.StartedAt}
	if prev == nil {
		return d
	}
	d.From = prev.StartedAt
	pa := map[string]*model.Asset{}
	for i := range prev.Assets {
		pa[prev.Assets[i].Name] = &prev.Assets[i]
	}
	ca := map[string]*model.Asset{}
	for i := range cur.Assets {
		ca[cur.Assets[i].Name] = &cur.Assets[i]
	}
	var names []string
	for n := range ca {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := ca[n]
		p, existed := pa[n]
		if !existed {
			d.NewHosts = append(d.NewHosts, n)
			continue
		}
		if !p.Alive && c.Alive {
			d.WentAlive = append(d.WentAlive, n)
		}
		if p.Alive && !c.Alive {
			d.WentDark = append(d.WentDark, n)
		}
		setChange(&d.Changes, n, "ip addresses", p.DNS.IPs(), c.DNS.IPs())
		scalarChange(&d.Changes, n, "cname", p.DNS.CNAME, c.DNS.CNAME)
		if p.CT != nil && c.CT != nil {
			if c.CT.CertCount > p.CT.CertCount {
				scalarChange(&d.Changes, n, "certificates in CT logs", fmt.Sprint(p.CT.CertCount), fmt.Sprint(c.CT.CertCount))
			}
			scalarChange(&d.Changes, n, "latest certificate issuer", p.CT.LatestIssuer, c.CT.LatestIssuer)
		}
		if p.Web != nil && c.Web != nil && p.Web.Error == "" && c.Web.Error == "" {
			scalarChange(&d.Changes, n, "http status", fmt.Sprint(p.Web.Status), fmt.Sprint(c.Web.Status))
			scalarChange(&d.Changes, n, "server header", p.Web.Server, c.Web.Server)
			scalarChange(&d.Changes, n, "page title", p.Web.Title, c.Web.Title)
			setChange(&d.Changes, n, "technologies", p.Web.Tech, c.Web.Tech)
			if p.Web.TLS != nil && c.Web.TLS != nil {
				scalarChange(&d.Changes, n, "tls issuer", p.Web.TLS.Issuer, c.Web.TLS.Issuer)
				if !p.Web.TLS.NotAfter.Equal(c.Web.TLS.NotAfter) {
					scalarChange(&d.Changes, n, "tls expiry", p.Web.TLS.NotAfter.Format("2006-01-02"), c.Web.TLS.NotAfter.Format("2006-01-02"))
				}
			}
		}
	}
	for n := range pa {
		if _, ok := ca[n]; !ok {
			d.RemovedHosts = append(d.RemovedHosts, n)
		}
	}
	sort.Strings(d.RemovedHosts)

	// apex-level changes
	pap, cap := prev.Apex, cur.Apex
	dom := cur.Domain
	setChange(&d.ApexChanges, dom, "name servers", pap.NS, cap.NS)
	setChange(&d.ApexChanges, dom, "mail servers (MX)", pap.MX, cap.MX)
	setChange(&d.ApexChanges, dom, "SPF", pap.SPF, cap.SPF)
	scalarChange(&d.ApexChanges, dom, "DMARC", pap.DMARC, cap.DMARC)
	var ptxt, ctxt []string
	for _, t := range pap.TXT {
		if !strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			ptxt = append(ptxt, t)
		}
	}
	for _, t := range cap.TXT {
		if !strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			ctxt = append(ctxt, t)
		}
	}
	setChange(&d.ApexChanges, dom, "TXT records", ptxt, ctxt)
	setChange(&d.ApexChanges, dom, "third-party services", pap.Services, cap.Services)
	if pap.RDAP != nil && cap.RDAP != nil {
		scalarChange(&d.ApexChanges, dom, "registrar", pap.RDAP.Registrar, cap.RDAP.Registrar)
		scalarChange(&d.ApexChanges, dom, "registration expiry", tstr(pap.RDAP.Expires), tstr(cap.RDAP.Expires))
		setChange(&d.ApexChanges, dom, "registry name servers", pap.RDAP.Nameservers, cap.RDAP.Nameservers)
	}
	if pap.Wildcard != cap.Wildcard {
		scalarChange(&d.ApexChanges, dom, "wildcard DNS", fmt.Sprint(pap.Wildcard), fmt.Sprint(cap.Wildcard))
	}

	// findings
	pf := map[string]model.Finding{}
	for _, f := range prev.Findings {
		pf[f.Key()] = f
	}
	cf := map[string]model.Finding{}
	for _, f := range cur.Findings {
		cf[f.Key()] = f
		if _, ok := pf[f.Key()]; !ok {
			d.NewFindings = append(d.NewFindings, f)
		}
	}
	for k, f := range pf {
		if _, ok := cf[k]; !ok {
			d.ResolvedFindings = append(d.ResolvedFindings, f)
		}
	}
	sort.Slice(d.ResolvedFindings, func(i, j int) bool { return d.ResolvedFindings[i].Key() < d.ResolvedFindings[j].Key() })
	return d
}

// Lookalike compares two look-alike scans of the same domain.
func Lookalike(prev, cur *model.LookalikeScan) *model.LookalikeDiff {
	d := &model.LookalikeDiff{Domain: cur.Domain, To: cur.StartedAt}
	if prev == nil {
		return d
	}
	d.From = prev.StartedAt
	pm := map[string]model.LookalikeCandidate{}
	for _, c := range prev.Candidates {
		pm[c.Domain] = c
	}
	rank := map[string]int{"none": 0, "owned": 0, "low": 1, "medium": 2, "high": 3}
	for _, c := range cur.Candidates {
		if !c.Registered {
			continue
		}
		p, seen := pm[c.Domain]
		switch {
		case !seen || !p.Registered:
			d.Changes = append(d.Changes, model.LookalikeChange{Domain: c.Domain, Kind: "new-registration",
				Detail: fmt.Sprintf("newly registered (%s), level %s", c.Technique, c.Level)})
		default:
			if len(c.MX) > 0 && len(p.MX) == 0 {
				d.Changes = append(d.Changes, model.LookalikeChange{Domain: c.Domain, Kind: "mx-added",
					Detail: "started accepting mail: " + strings.Join(c.MX, ", ")})
			}
			if c.FreshCert && !p.FreshCert {
				d.Changes = append(d.Changes, model.LookalikeChange{Domain: c.Domain, Kind: "cert-issued", Detail: "new TLS certificate issued"})
			}
			if rank[c.Level] > rank[p.Level] {
				d.Changes = append(d.Changes, model.LookalikeChange{Domain: c.Domain, Kind: "level-up",
					Detail: fmt.Sprintf("risk rose from %s to %s", p.Level, c.Level)})
			} else if rank[c.Level] < rank[p.Level] {
				d.Changes = append(d.Changes, model.LookalikeChange{Domain: c.Domain, Kind: "level-down",
					Detail: fmt.Sprintf("risk fell from %s to %s", p.Level, c.Level)})
			}
		}
	}
	cm := map[string]model.LookalikeCandidate{}
	for _, c := range cur.Candidates {
		cm[c.Domain] = c
	}
	for _, p := range prev.Candidates {
		if p.Registered {
			if c, ok := cm[p.Domain]; ok && !c.Registered {
				d.Changes = append(d.Changes, model.LookalikeChange{Domain: p.Domain, Kind: "dropped", Detail: "no longer registered / resolving"})
			}
		}
	}
	sort.SliceStable(d.Changes, func(i, j int) bool { return d.Changes[i].Domain < d.Changes[j].Domain })
	return d
}
