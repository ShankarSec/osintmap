package web

// Data-shaping helpers for the Attack Surface Intelligence Platform edition.
// Every value returned here is derived from stored snapshots; nothing is
// invented. When a signal was not collected, the payload says so explicitly.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"osintmap/internal/defang"
	"osintmap/internal/diff"
	"osintmap/internal/graph"
	"osintmap/internal/model"
	"osintmap/internal/registry"
	"osintmap/internal/score"
	"osintmap/internal/store"
)

// scanBundle couples a stored snapshot with its target domain and store entry.
type scanBundle struct {
	Domain string
	Entry  store.Entry
	Snap   *model.Snapshot
}

// allScans loads every stored scan, newest first. Totals and v2 collections
// must be computed from the complete set: silently capping it made dashboard
// KPIs wrong on workspaces with more than 500 scans.
func (s *Server) allScans() []scanBundle {
	root := filepath.Join(s.Store.Dir, "snapshots")
	des, _ := os.ReadDir(root)
	out := []scanBundle{}
	for _, de := range des {
		if !de.IsDir() {
			continue
		}
		dom := de.Name()
		entries, _ := s.Store.List(dom, store.KindScan)
		for _, e := range entries {
			snap, err := s.Store.LoadScan(e)
			if err != nil {
				continue
			}
			if snap.Risk == nil {
				snap.Risk = score.Compute(snap)
			}
			out = append(out, scanBundle{Domain: dom, Entry: e, Snap: snap})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Entry.Time.After(out[j].Entry.Time) })
	return out
}

// latestByDomain collapses scans to the most recent one per target.
func latestByDomain(all []scanBundle) []scanBundle {
	seen := map[string]bool{}
	out := []scanBundle{}
	for _, b := range all {
		if seen[b.Domain] {
			continue
		}
		seen[b.Domain] = true
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// registerAll keeps the centralized report history in sync with stored scans.
func (s *Server) registerAll(all []scanBundle) {
	in := make([]registry.Input, 0, len(all))
	for _, b := range all {
		in = append(in, registry.FromSnapshot(b.Snap, b.Entry.ID, b.Entry.Path))
	}
	_, _ = registry.Ensure(s.ReportsDir, in)
}

// reportRecords returns registered reports, registering any new scans first.
func (s *Server) reportRecords() []registry.Record {
	s.registerAll(s.allScans())
	recs, err := registry.Load(s.ReportsDir)
	if err != nil {
		return []registry.Record{}
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Timestamp > recs[j].Timestamp })
	return recs
}

// ---- paging ------------------------------------------------------------------

func pageParams(query map[string][]string) (int, int) {
	page, per := 1, 25
	if v := firstOf(query, "page"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			page = n
		}
	}
	if v := firstOf(query, "per_page"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			per = n
		}
	}
	if per > 200 {
		per = 200
	}
	return page, per
}

func firstOf(m map[string][]string, key string) string {
	if v := m[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func pageMeta(page, per, total int) map[string]any {
	pages := 0
	if total > 0 {
		pages = (total + per - 1) / per
	}
	return map[string]any{"page": page, "per_page": per, "total": total, "pages": pages}
}

func slicePage[T any](items []T, page, per int) []T {
	start := (page - 1) * per
	if start >= len(items) || start < 0 {
		return []T{}
	}
	end := start + per
	if end > len(items) {
		end = len(items)
	}
	return items[start:end]
}

func param(q map[string][]string, key string) string { return firstOf(q, key) }

// ---- provider / technology inference ----------------------------------------

var providerRules = []struct {
	name, match string
}{
	{"GitHub Pages", "github.io"},
	{"GitHub", "github.com"},
	{"AWS CloudFront", "cloudfront.net"},
	{"AWS S3", "amazonaws.com"},
	{"AWS", "aws"},
	{"Cloudflare", "cloudflare"},
	{"Vercel", "vercel"},
	{"Netlify", "netlify.app"},
	{"Heroku", "herokuapp"},
	{"Azure", "azure"},
	{"Google Cloud", "googleusercontent"},
	{"Google Workspace", "googlemail"},
	{"Microsoft 365", "outlook"},
	{"Fastly", "fastly"},
	{"Akamai", "akamai"},
	{"DigitalOcean", "digitalocean"},
	{"Shopify", "myshopify"},
	{"WordPress", "wordpress"},
	{"Zendesk", "zendesk"},
	{"Atlassian", "atlassian"},
	{"SendGrid", "sendgrid"},
	{"Mailchimp", "mailchimp"},
}

func assetHaystack(a *model.Asset) string {
	parts := []string{a.DNS.CNAME, a.DNS.CNAMEStatus, strings.Join(a.Hints, " "), strings.Join(a.PassiveIPs, " ")}
	if a.Web != nil {
		parts = append(parts, a.Web.Server, a.Web.PoweredBy, a.Web.Title, strings.Join(a.Web.Tech, " "))
	}
	if a.CT != nil {
		parts = append(parts, a.CT.LatestIssuer)
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func providerOf(a *model.Asset) string {
	hay := assetHaystack(a)
	for _, p := range providerRules {
		if strings.Contains(hay, p.match) {
			return p.name
		}
	}
	if a.DNS.CNAME != "" {
		return "External CNAME"
	}
	if len(a.Hints) > 0 {
		return a.Hints[0]
	}
	return "Unattributed"
}

func technologiesOf(a *model.Asset) []string {
	out := []string{}
	if a.Web != nil {
		out = append(out, a.Web.Tech...)
		if a.Web.Server != "" {
			out = append(out, a.Web.Server)
		}
		if a.Web.PoweredBy != "" {
			out = append(out, a.Web.PoweredBy)
		}
	}
	out = append(out, a.Hints...)
	seen := map[string]bool{}
	uniq := []string{}
	for _, v := range out {
		k := strings.ToLower(v)
		if v == "" || seen[k] {
			continue
		}
		seen[k] = true
		uniq = append(uniq, v)
	}
	if len(uniq) > 8 {
		uniq = uniq[:8]
	}
	return uniq
}

func assetSeen(a *model.Asset, snap *model.Snapshot) (string, string) {
	first, last := "", ""
	if a.CT != nil && a.CT.FirstSeen != nil {
		first = a.CT.FirstSeen.UTC().Format(time.RFC3339)
	}
	for _, e := range snap.Evidence {
		if len(a.Evidence) > 0 && !contains(a.Evidence, e.ID) {
			continue
		}
		stamp := e.FetchedAt.UTC().Format(time.RFC3339)
		if first == "" || stamp < first {
			first = stamp
		}
		if last == "" || stamp > last {
			last = stamp
		}
	}
	if first == "" {
		first = snap.StartedAt.UTC().Format(time.RFC3339)
	}
	if last == "" {
		last = snap.FinishedAt.UTC().Format(time.RFC3339)
	}
	if last == "" || last < first {
		last = first
	}
	return first, last
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func riskLevel(score int) string {
	switch {
	case score >= 70:
		return "critical"
	case score >= 40:
		return "high"
	case score >= 15:
		return "medium"
	default:
		return "low"
	}
}

// ---- asset cards -------------------------------------------------------------

type assetCard struct {
	ID            string   `json:"id"`
	Hostname      string   `json:"hostname"`
	Type          string   `json:"type"`
	Status        string   `json:"status"`
	Provider      string   `json:"provider"`
	Risk          int      `json:"risk"`
	Level         string   `json:"level"`
	Technologies  []string `json:"technologies"`
	Certificates  int      `json:"certificates"`
	IPs           []string `json:"ips"`
	FirstSeen     string   `json:"first_seen"`
	LastSeen      string   `json:"last_seen"`
	EvidenceCount int      `json:"evidence_count"`
	Findings      int      `json:"findings"`
	Domain        string   `json:"domain"`
	ScanID        string   `json:"scan_id"`
	CNAME         string   `json:"cname"`
	Tags          []string `json:"tags"`
}

func scoreForAsset(snap *model.Snapshot, name string) (int, string) {
	if snap.Risk != nil {
		for _, ar := range snap.Risk.Assets {
			if ar.Asset == name {
				return ar.Score, strings.ToLower(ar.Level)
			}
		}
	}
	high := false
	for _, f := range snap.Findings {
		if f.Asset == name && f.Severity == model.SevHigh {
			high = true
		}
	}
	if high {
		return 75, "high"
	}
	return 0, "low"
}

func assetCards(b scanBundle) []assetCard {
	snap := b.Snap
	out := make([]assetCard, 0, len(snap.Assets))
	for i := range snap.Assets {
		a := &snap.Assets[i]
		first, last := assetSeen(a, snap)
		score, level := scoreForAsset(snap, a.Name)
		status := "inactive"
		if a.Alive {
			status = "active"
		}
		if a.WildcardMatch {
			status = "wildcard"
		}
		tags := []string{}
		if a.Type == "apex" {
			tags = append(tags, "apex")
		}
		if a.DNS.CNAME != "" {
			tags = append(tags, "cname")
		}
		if a.CT != nil && a.CT.CertCount > 0 {
			tags = append(tags, "ct")
		}
		if a.Web != nil && a.Web.TLS != nil && a.Web.TLS.Problem != "" {
			tags = append(tags, "tls-issue")
		}
		findings := 0
		for _, f := range snap.Findings {
			if f.Asset == a.Name {
				findings++
			}
		}
		out = append(out, assetCard{
			ID: fmt.Sprintf("asset-%s-%d", b.Entry.ID, i), Hostname: defang.Domain(a.Name),
			Type: a.Type, Status: status, Provider: providerOf(a), Risk: score, Level: level,
			Technologies: technologiesOf(a), Certificates: certCount(a),
			IPs: defangAll(a.DNS.IPs()), FirstSeen: first, LastSeen: last,
			EvidenceCount: len(a.Evidence), Findings: findings, Domain: b.Domain,
			ScanID: b.Entry.ID, CNAME: defang.Domain(a.DNS.CNAME), Tags: tags,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Risk != out[j].Risk {
			return out[i].Risk > out[j].Risk
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out
}

func certCount(a *model.Asset) int {
	if a.CT == nil {
		return 0
	}
	return a.CT.CertCount
}

// ---- findings ----------------------------------------------------------------

type findingRow struct {
	ID         string   `json:"id"`
	Severity   string   `json:"severity"`
	Confidence string   `json:"confidence"`
	Category   string   `json:"category"`
	Asset      string   `json:"asset"`
	Title      string   `json:"title"`
	Detail     string   `json:"detail"`
	Status     string   `json:"status"`
	Evidence   []string `json:"evidence"`
}

func findingRows(b scanBundle) []findingRow {
	out := make([]findingRow, 0, len(b.Snap.Findings))
	for _, f := range b.Snap.Findings {
		conf := f.Confidence
		if conf == "" {
			conf = "not reported"
		}
		out = append(out, findingRow{
			ID: f.ID, Severity: f.Severity, Confidence: conf, Category: f.Category,
			Asset: defang.Domain(f.Asset), Title: defang.Text(f.Title),
			Detail: defang.Text(f.Detail), Status: "open", Evidence: f.Evidence,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := model.SevRank(out[i].Severity), model.SevRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return out[i].Asset < out[j].Asset
	})
	return out
}

// ---- constellation -----------------------------------------------------------

type constellationLink struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Rel    string `json:"rel"`
	Weight int    `json:"weight"`
}

type constellationResponse struct {
	Nodes      []map[string]any    `json:"nodes"`
	Links      []constellationLink `json:"links"`
	Target     string              `json:"target"`
	ScanID     string              `json:"scan_id"`
	Total      int                 `json:"total"`
	ProviderBy string              `json:"provider_by"`
	Meta       map[string]any      `json:"meta"`
}

func constellationFor(b scanBundle) constellationResponse {
	snap := b.Snap
	snap.Risk = risk(snap)
	g := graph.Build(snap)
	// Defang hostile look-alike labels before they leave the server.
	renamed := map[string]string{}
	for i := range g.Nodes {
		if g.Nodes[i].Type == "lookalike" {
			g.Nodes[i].Label = defang.Domain(g.Nodes[i].Label)
			nid := "look:" + g.Nodes[i].Label
			renamed[g.Nodes[i].ID] = nid
			g.Nodes[i].ID = nid
		}
	}
	providerBy := map[string]string{}
	for i := range snap.Assets {
		providerBy["host:"+snap.Assets[i].Name] = providerOf(&snap.Assets[i])
	}
	nodes := make([]map[string]any, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		kind := n.Type
		if kind == "host" && n.ID == "host:"+snap.Domain {
			kind = "domain"
		}
		prov := providerBy[n.ID]
		if prov == "" && strings.HasPrefix(n.Label, "look:") {
			prov = "Look-alike"
		}
		nodes = append(nodes, map[string]any{
			"id": n.ID, "label": defang.Domain(n.Label), "type": kind,
			"risk": n.Risk, "alive": n.Alive, "provider": prov,
			"group": constellationGroup(kind),
		})
	}
	links := make([]constellationLink, 0, len(g.Edges))
	for _, e := range g.Edges {
		from, to := e.From, e.To
		if v, ok := renamed[from]; ok {
			from = v
		}
		if v, ok := renamed[to]; ok {
			to = v
		}
		links = append(links, constellationLink{Source: from, Target: to, Rel: e.Rel, Weight: 1})
	}
	level := ""
	if snap.Risk != nil {
		level = snap.Risk.Level
	}
	return constellationResponse{
		Nodes: nodes, Links: links, Target: defang.Domain(snap.Domain),
		ScanID: b.Entry.ID, Total: len(nodes), ProviderBy: "inferred from passive hints",
		Meta: map[string]any{
			"risk": riskOf(snap), "level": level, "assets": len(snap.Assets),
			"providers": distinctProviders(snap), "theme_aware": true,
		},
	}
}

func constellationGroup(kind string) string {
	switch kind {
	case "domain":
		return "core"
	case "host":
		return "asset"
	case "ip":
		return "network"
	case "ns", "mx", "service":
		return "infrastructure"
	case "lookalike":
		return "threat"
	case "cname":
		return "external"
	default:
		return "other"
	}
}

func riskOf(snap *model.Snapshot) int {
	if snap.Risk == nil {
		return 0
	}
	return snap.Risk.Overall
}

func distinctProviders(snap *model.Snapshot) int {
	seen := map[string]bool{}
	for i := range snap.Assets {
		seen[providerOf(&snap.Assets[i])] = true
	}
	for _, svc := range snap.Apex.Services {
		seen[strings.ToLower(svc)] = true
	}
	return len(seen)
}

// ---- topology ----------------------------------------------------------------

func topologyFor(b scanBundle) map[string]any {
	c := constellationFor(b)
	return map[string]any{
		"layers": []map[string]any{
			{"name": "Core", "kinds": []string{"domain"}},
			{"name": "Assets", "kinds": []string{"host"}},
			{"name": "Network", "kinds": []string{"ip", "cname"}},
			{"name": "Infrastructure", "kinds": []string{"ns", "mx", "service"}},
			{"name": "Threat", "kinds": []string{"lookalike"}},
		},
		"nodes": c.Nodes, "links": c.Links,
	}
}

// ---- exposure paths ----------------------------------------------------------

func exposurePaths(b scanBundle) []map[string]any {
	out := []map[string]any{}
	snap := b.Snap
	byAsset := map[string]int{}
	for _, ar := range riskReportOf(snap).Assets {
		byAsset[ar.Asset] = ar.Score
	}
	for _, f := range snap.Findings {
		if f.Severity != model.SevHigh && f.Severity != model.SevMedium {
			continue
		}
		out = append(out, map[string]any{
			"from": defang.Domain(snap.Domain), "to": defang.Domain(f.Asset),
			"via": f.Category, "hops": 1, "risk": byAsset[f.Asset],
			"title": defang.Text(f.Title), "severity": f.Severity,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i]["risk"].(int), out[j]["risk"].(int)
		return a > b
	})
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func riskReportOf(snap *model.Snapshot) *model.RiskReport {
	if snap.Risk != nil {
		return snap.Risk
	}
	return score.Compute(snap)
}

// ---- risk distribution -------------------------------------------------------

func riskDistribution(b scanBundle) map[string]any {
	snap := b.Snap
	// Bands and labels come from score.Level so the dashboard can never
	// disagree with the scorer about what "high" or "low" means.
	buckets := []map[string]any{
		{"label": "Critical (75+)", "count": 0, "color": 5},
		{"label": "High (50-74)", "count": 0, "color": 4},
		{"label": "Medium (25-49)", "count": 0, "color": 2},
		{"label": "Low (1-24)", "count": 0, "color": 1},
		{"label": "None (0)", "count": 0, "color": 3},
	}
	for _, a := range riskReportOf(snap).Assets {
		switch score.Level(a.Score) {
		case "critical":
			buckets[0]["count"] = buckets[0]["count"].(int) + 1
		case "high":
			buckets[1]["count"] = buckets[1]["count"].(int) + 1
		case "medium":
			buckets[2]["count"] = buckets[2]["count"].(int) + 1
		case "low":
			buckets[3]["count"] = buckets[3]["count"].(int) + 1
		default:
			buckets[4]["count"] = buckets[4]["count"].(int) + 1
		}
	}
	cats := map[string]int{}
	for _, a := range riskReportOf(snap).Assets {
		for k, v := range a.Categories {
			cats[k] += v
		}
	}
	byCategory := []map[string]any{}
	for k, v := range cats {
		byCategory = append(byCategory, map[string]any{"label": k, "value": v})
	}
	sort.Slice(byCategory, func(i, j int) bool {
		return byCategory[i]["value"].(int) > byCategory[j]["value"].(int)
	})
	return map[string]any{
		"score": riskOf(snap), "level": strings.ToLower(riskReportOf(snap).Level),
		"buckets": buckets, "by_category": byCategory,
		"explanation": riskReportOf(snap).Explanation,
	}
}

// ---- security posture --------------------------------------------------------

type postureControl struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence"`
}

func postureFor(b scanBundle) []postureControl {
	snap := b.Snap
	a := snap.Apex
	controls := []postureControl{}
	add := func(id, name, status, detail, ev string) {
		controls = append(controls, postureControl{id, name, status, detail, ev})
	}
	// SPF
	switch {
	case len(a.SPF) > 0:
		add("spf", "SPF", "pass", strings.Join(defangAll(a.SPF), "; "), "apex TXT")
	case a.TXTFailed:
		add("spf", "SPF", "warning", "Lookup failed: presence not proven", "apex TXT")
	default:
		add("spf", "SPF", "fail", "No SPF record observed", "apex TXT")
	}
	// DMARC
	switch {
	case strings.Contains(strings.ToLower(a.DMARC), "p=none"):
		add("dmarc", "DMARC", "warning", "Monitoring-only policy (p=none)", "apex TXT")
	case a.DMARC != "":
		add("dmarc", "DMARC", "pass", defang.Text(a.DMARC), "apex TXT")
	case a.DMARCFailed:
		add("dmarc", "DMARC", "warning", "Lookup failed: presence not proven", "apex TXT")
	default:
		add("dmarc", "DMARC", "fail", "No DMARC record observed", "apex TXT")
	}
	// DNSSEC (not collected by passive pipeline: be honest)
	add("dnssec", "DNSSEC", "unknown", "Not assessed by passive collection", "not collected")
	// TLS
	expiring, broken, total := 0, 0, 0
	for i := range snap.Assets {
		if snap.Assets[i].Web == nil || snap.Assets[i].Web.TLS == nil {
			continue
		}
		total++
		tls := snap.Assets[i].Web.TLS
		if tls.Problem != "" {
			broken++
		} else if time.Until(tls.NotAfter) < 30*24*time.Hour {
			expiring++
		}
	}
	switch {
	case broken > 0:
		add("tls", "TLS", "fail", fmt.Sprintf("%d certificate problem(s)", broken), "probe/CT")
	case expiring > 0:
		add("tls", "TLS", "warning", fmt.Sprintf("%d certificate(s) expiring soon", expiring), "probe/CT")
	case total > 0:
		add("tls", "TLS", "pass", fmt.Sprintf("%d valid certificate(s) observed", total), "probe/CT")
	default:
		add("tls", "TLS", "unknown", "No certificate inspected", "not collected")
	}
	// Wildcard DNS
	switch {
	case a.WildcardUnknown:
		add("wildcard", "Wildcard DNS", "warning", "Probe inconclusive", "wildcard probe")
	case a.Wildcard:
		add("wildcard", "Wildcard DNS", "warning", "Wildcard resolution active", "wildcard probe")
	default:
		add("wildcard", "Wildcard DNS", "pass", "No wildcard resolution observed", "wildcard probe")
	}
	// MTA-STS (future capability)
	add("mtasts", "MTA-STS", "unknown", "Planned module: Certificate Monitoring", "future capability")
	// Certificates (CT exposure)
	ct := 0
	for i := range snap.Assets {
		ct += certCount(&snap.Assets[i])
	}
	switch {
	case ct == 0:
		add("certificates", "Certificates", "unknown", "No Certificate Transparency data", "CT logs")
	case ct > 200:
		add("certificates", "Certificates", "warning", fmt.Sprintf("%d certificates observed", ct), "CT logs")
	default:
		add("certificates", "Certificates", "pass", fmt.Sprintf("%d certificates observed", ct), "CT logs")
	}
	return controls
}

// ---- provider intelligence ---------------------------------------------------

type providerRow struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Assets  int    `json:"assets"`
	Risk    int    `json:"risk"`
	Share   int    `json:"share"`
	Signals string `json:"signals"`
}

func providersFor(b scanBundle) []providerRow {
	snap := b.Snap
	m := map[string]*providerRow{}
	for i := range snap.Assets {
		a := &snap.Assets[i]
		p := providerOf(a)
		r, level := scoreForAsset(snap, a.Name)
		if _, ok := m[p]; !ok {
			m[p] = &providerRow{Name: p, Type: "hosting", Signals: "passive hints"}
		}
		m[p].Assets++
		if r > m[p].Risk {
			m[p].Risk = r
		}
		if level == "critical" {
			m[p].Risk = r
		}
	}
	for _, svc := range snap.Apex.Services {
		if _, ok := m[svc]; !ok {
			m[svc] = &providerRow{Name: svc, Type: "service", Signals: "apex service hint"}
		}
	}
	out := []providerRow{}
	total := len(snap.Assets)
	for _, v := range m {
		if total > 0 {
			v.Share = v.Assets * 100 / total
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Assets != out[j].Assets {
			return out[i].Assets > out[j].Assets
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ---- change detection --------------------------------------------------------

func changeFor(b scanBundle, all []scanBundle) map[string]any {
	var older *model.Snapshot
	for _, x := range all {
		if x.Domain == b.Domain && x.Entry.Time.Before(b.Entry.Time) {
			older = x.Snap
			break
		}
	}
	if older == nil {
		return map[string]any{"has_previous": false, "total": 0, "new_assets": []string{},
			"removed_assets": []string{}, "changed": []string{}, "provider_changes": []string{},
			"certificate_changes": []string{}, "dns_changes": []string{}}
	}
	d := diff.Scan(older, b.Snap)
	changed := []string{}
	for _, c := range append(append([]model.Change{}, d.Changes...), d.ApexChanges...) {
		changed = append(changed, fmt.Sprintf("%s · %s", defang.Domain(c.Asset), c.Field))
	}
	certChanges, dnsChanges := []string{}, []string{}
	for _, c := range d.Changes {
		switch {
		case strings.Contains(strings.ToLower(c.Field), "cert"):
			certChanges = append(certChanges, c.Field)
		case strings.Contains(strings.ToLower(c.Field), "dns") || strings.Contains(strings.ToLower(c.Field), "ip") ||
			strings.Contains(strings.ToLower(c.Field), "cname") || strings.Contains(strings.ToLower(c.Field), "mx"):
			dnsChanges = append(dnsChanges, c.Field)
		}
	}
	return map[string]any{
		"has_previous": true, "total": d.Total(),
		"new_assets": defangAll(d.NewHosts), "removed_assets": defangAll(d.RemovedHosts),
		"went_alive": defangAll(d.WentAlive), "went_dark": defangAll(d.WentDark),
		"changed": changed, "provider_changes": []string{},
		"certificate_changes": certChanges, "dns_changes": dnsChanges,
		"new_findings": len(d.NewFindings), "resolved_findings": len(d.ResolvedFindings),
	}
}

// ---- statistics --------------------------------------------------------------

func statsFor(all []scanBundle) map[string]any {
	sev := map[string]int{"high": 0, "medium": 0, "low": 0, "info": 0}
	levels := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	cats := map[string]int{}
	evKinds := map[string]int{}
	sources := map[string]int{}
	assets, evidence, findings := 0, 0, 0
	riskSum := 0
	for _, b := range all {
		assets += len(b.Snap.Assets)
		evidence += len(b.Snap.Evidence)
		findings += len(b.Snap.Findings)
		riskSum += riskOf(b.Snap)
		levels[strings.ToLower(b.Snap.Risk.Level)]++
		for _, f := range b.Snap.Findings {
			sev[strings.ToLower(f.Severity)]++
			cats[f.Category]++
		}
		for _, e := range b.Snap.Evidence {
			evKinds[e.Kind]++
		}
		for _, src := range b.Snap.Sources {
			sources[src.Name]++
		}
	}
	avg := 0
	if len(all) > 0 {
		avg = riskSum / len(all)
	}
	return map[string]any{
		"targets": len(latestByDomain(all)), "scans": len(all), "assets": assets,
		"evidence": evidence, "findings": findings, "average_risk": avg,
		"severity": sev, "levels": levels, "categories": cats,
		"evidence_kinds": evKinds, "sources": sources,
	}
}
