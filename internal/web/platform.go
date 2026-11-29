package web

// Platform REST API. These endpoints shape only data that already exists in
// stored snapshots and in the centralized report registry. Mutating endpoints
// are local-only and protected by the same-origin header enforced in guard().

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"osintmap/internal/audit"
	"osintmap/internal/defang"
	"osintmap/internal/diff"
	"osintmap/internal/domain"
	"osintmap/internal/evidence"
	"osintmap/internal/model"
	"osintmap/internal/product"
	"osintmap/internal/rbac"
	"osintmap/internal/registry"
	"osintmap/internal/store"
)

var safeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$`)

// ---- identity & capabilities --------------------------------------------------

func (s *Server) apiProduct(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"name": product.Name, "tagline": product.Tagline, "version": product.Version,
		"author": product.Author, "github": product.GitHub, "website": product.Website,
		"edition": "Local Edition", "offline": true, "passive_by_default": true,
		"enterprise": false, "rbac_enforcement": "server-side",
		"branding": map[string]string{
			"login": product.Branding("login"), "about": product.Branding("about"),
			"report": product.Branding("report"), "export": product.Branding("export"),
		},
		"capabilities": map[string]any{
			"current": []string{"Attack Surface Discovery", "Asset Intelligence", "DNS Intelligence",
				"Certificate Intelligence", "Provider Intelligence", "Asset History", "Risk Analytics",
				"Evidence Management", "Executive Reporting"},
		},
		"themes":    []string{"midnight", "arctic", "cyber"},
		"signature": "Attack Surface Constellation",
	})
}

func (s *Server) apiMe(w http.ResponseWriter, _ *http.Request) {
	role := s.role()
	granted := rbac.Permissions(role)
	perms := make([]string, 0, len(granted))
	for _, p := range granted {
		perms = append(perms, string(p))
	}
	writeJSON(w, map[string]any{
		"user": map[string]any{"id": "local-operator", "name": "Local Operator", "role": string(role)},
		"role": string(role), "roles": rbac.RoleNames(),
		"permissions": perms, "mode": "local-single-user",
		"note": "The access profile is fixed by local server configuration. Request headers and browser selectors cannot change it.",
	})
}

// ---- helpers ------------------------------------------------------------------

func (s *Server) bundleFrom(r *http.Request) (scanBundle, error) {
	dom, err := domain.Normalize(param(r.URL.Query(), "domain"))
	if err != nil {
		return scanBundle{}, fmt.Errorf("invalid domain")
	}
	entries, _ := s.Store.List(dom, store.KindScan)
	if len(entries) == 0 {
		return scanBundle{}, fmt.Errorf("no stored scans for this target")
	}
	id := param(r.URL.Query(), "id")
	e := entries[len(entries)-1]
	if id != "" {
		e, err = store.Find(entries, id)
		if err != nil {
			return scanBundle{}, fmt.Errorf("scan not found")
		}
	}
	snap, err := s.Store.LoadScan(e)
	if err != nil {
		return scanBundle{}, fmt.Errorf("scan could not be loaded")
	}
	if snap.Risk == nil {
		snap.Risk = scoreFor(snap)
	}
	return scanBundle{Domain: dom, Entry: e, Snap: snap}, nil
}

func scoreFor(snap *model.Snapshot) *model.RiskReport {
	return riskReportOf(snap)
}

// recordAudit is the only way a mutation writes an audit event. Errors are
// returned to the caller, which must abort or roll back the state change.
func (s *Server) recordAudit(action, target, result, detail string) error {
	s.ensureSecurity()
	s.Audit.SetIdentity("local-operator", string(s.role()))
	return s.Audit.Record(context.Background(), action, target, result, detail)
}

// auditStatus exposes real chain verification instead of assuming the log is
// intact because a file happens to exist.
func (s *Server) auditStatus() (string, string) {
	s.ensureSecurity()
	rep, err := audit.Validate(s.Audit.Writer.Path)
	if err != nil || !rep.Valid {
		return "failed", "audit chain verification failed"
	}
	return "verified", fmt.Sprintf("%d chained audit event(s)", rep.Entries-rep.Legacy)
}

// ---- command center -----------------------------------------------------------

// integritySnapshot reports the result of an actual rebuild-and-compare check
// on the newest report folder that carries a manifest. It never claims a scan
// is verified merely because a hash field happens to be populated.
func (s *Server) integritySnapshot() (string, string) {
	root := s.ReportsDir
	des, err := os.ReadDir(root)
	if err != nil {
		return "unavailable", "no report folders to verify"
	}
	type candidate struct {
		path string
		mod  time.Time
	}
	var newest *candidate
	for _, de := range des {
		if !de.IsDir() {
			continue
		}
		runs, err := os.ReadDir(filepath.Join(root, de.Name()))
		if err != nil {
			continue
		}
		for _, run := range runs {
			if !run.IsDir() {
				continue
			}
			dir := filepath.Join(root, de.Name(), run.Name())
			if _, err := os.Stat(filepath.Join(dir, evidence.SumsFile)); err != nil {
				continue
			}
			info, err := run.Info()
			if err != nil {
				continue
			}
			if newest == nil || info.ModTime().After(newest.mod) {
				newest = &candidate{path: dir, mod: info.ModTime()}
			}
		}
	}
	if newest == nil {
		return "unavailable", "no integrity manifest recorded"
	}
	res, err := evidence.Verify(newest.path)
	if err != nil {
		return "error", "integrity check could not run"
	}
	if !res.Clean() {
		return "failed", fmt.Sprintf("%d modified, %d missing, %d extra file(s)", len(res.Modified), len(res.Missing), len(res.Extra))
	}
	return "verified", fmt.Sprintf("%d file(s) re-hashed in newest report folder", len(res.OK))
}

func (s *Server) apiDashboard(w http.ResponseWriter, r *http.Request) {
	all := s.allScans()
	s.registerAll(all)
	recs := s.reportRecords()
	latest := latestByDomain(all)

	sev := map[string]int{"high": 0, "medium": 0, "low": 0, "info": 0}
	assets, evidence, findings, riskSum := 0, 0, 0, 0
	for _, b := range all {
		assets += len(b.Snap.Assets)
		evidence += len(b.Snap.Evidence)
		findings += len(b.Snap.Findings)
		riskSum += riskOf(b.Snap)
		for _, f := range b.Snap.Findings {
			sev[strings.ToLower(f.Severity)]++
		}
	}
	targets := []map[string]any{}
	heatmap := []map[string]any{}
	for _, b := range latest {
		hi, med, lo, info := 0, 0, 0, 0
		for _, f := range b.Snap.Findings {
			switch strings.ToLower(f.Severity) {
			case "high":
				hi++
			case "medium":
				med++
			case "low":
				lo++
			default:
				info++
			}
		}
		targets = append(targets, map[string]any{
			"domain": defang.Domain(b.Domain), "risk": riskOf(b.Snap),
			"level": strings.ToLower(riskReportOf(b.Snap).Level), "assets": len(b.Snap.Assets),
			"findings": len(b.Snap.Findings), "scans": len(allForDomain(all, b.Domain)),
			"scan_id": b.Entry.ID,
		})
		heatmap = append(heatmap, map[string]any{
			"domain": defang.Domain(b.Domain), "score": riskOf(b.Snap), "high": hi,
			"medium": med, "low": lo, "info": info,
		})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i]["risk"].(int) > targets[j]["risk"].(int) })

	discoveries := []map[string]any{}
	for _, b := range all {
		for i := range b.Snap.Assets {
			a := &b.Snap.Assets[i]
			score, level := scoreForAsset(b.Snap, a.Name)
			first, last := assetSeen(a, b.Snap)
			discoveries = append(discoveries, map[string]any{
				"hostname": defang.Domain(a.Name), "domain": defang.Domain(b.Domain),
				"type": a.Type, "provider": providerOf(a), "risk": score, "level": level,
				"first_seen": first, "last_seen": last, "status": map[bool]string{true: "active", false: "inactive"}[a.Alive],
			})
		}
	}
	sort.Slice(discoveries, func(i, j int) bool {
		return discoveries[i]["first_seen"].(string) > discoveries[j]["first_seen"].(string)
	})
	if len(discoveries) > 12 {
		discoveries = discoveries[:12]
	}

	active := []map[string]any{}
	for _, b := range all {
		for _, f := range b.Snap.Findings {
			active = append(active, map[string]any{
				"id": f.ID, "title": defang.Text(f.Title), "asset": defang.Domain(f.Asset),
				"domain": defang.Domain(b.Domain), "severity": f.Severity,
				"confidence": f.Confidence, "category": f.Category,
			})
		}
	}
	sort.SliceStable(active, func(i, j int) bool {
		return model.SevRank(active[i]["severity"].(string)) > model.SevRank(active[j]["severity"].(string))
	})
	if len(active) > 20 {
		active = active[:20]
	}

	integrityStatus, integrityDetail := s.integritySnapshot()
	auditStatus, auditDetail := s.auditStatus()
	health := "operational"
	if integrityStatus == "failed" || integrityStatus == "error" || auditStatus == "failed" {
		health = "degraded"
	}
	data := map[string]any{
		"generated": time.Now().UTC().Format(time.RFC3339),
		"kpis": map[string]any{
			"targets": len(latest), "assets": assets, "findings": findings, "evidence": evidence,
			"reports": len(recs), "high_risk": sev["high"],
			"average_risk": func() int {
				if len(all) > 0 {
					return riskSum / len(all)
				}
				return 0
			}(),
			"scans": len(all),
		},
		"recent_reports":       slicePage(recs, 1, 8),
		"latest_discoveries":   discoveries,
		"highest_risk_targets": targets,
		"risk_heatmap":         heatmap,
		"attack_surface_trend": trendSeries(all),
		"asset_growth":         growthSeries(all),
		"historical_changes":   changeSeries(all),
		"active_findings":      active,
		"system_health": map[string]any{
			"status": health, "offline": true, "loopback_only": true,
			"components": []map[string]any{
				{"name": "Snapshot store", "status": "ok", "detail": fmt.Sprintf("%d scans", len(all))},
				{"name": "Report registry", "status": "ok", "detail": fmt.Sprintf("%d registered reports", len(recs))},
				{"name": "Evidence integrity", "status": integrityStatus, "detail": integrityDetail},
				{"name": "Audit chain", "status": auditStatus, "detail": auditDetail},
				{"name": "Plugin runtime", "status": "ok", "detail": "built-in modules active"},
			},
		},
	}
	writeJSON(w, data)
}

func allForDomain(all []scanBundle, dom string) []scanBundle {
	out := []scanBundle{}
	for _, b := range all {
		if b.Domain == dom {
			out = append(out, b)
		}
	}
	return out
}

func trendSeries(all []scanBundle) []map[string]any {
	type point struct {
		label                     string
		assets, findings, risk, n int
	}
	m := map[string]*point{}
	for _, b := range all {
		k := b.Entry.Time.UTC().Format("2006-01-02")
		p, ok := m[k]
		if !ok {
			p = &point{label: k}
			m[k] = p
		}
		p.assets += len(b.Snap.Assets)
		p.findings += len(b.Snap.Findings)
		p.risk += riskOf(b.Snap)
		p.n++
	}
	keys := []string{}
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []map[string]any{}
	for _, k := range keys {
		p := m[k]
		out = append(out, map[string]any{"label": p.label, "assets": p.assets, "findings": p.findings, "risk": p.risk / p.n})
	}
	return out
}

func growthSeries(all []scanBundle) []map[string]any {
	byDate := trendSeries(all)
	prev := 0
	out := []map[string]any{}
	for _, p := range byDate {
		total := p["assets"].(int)
		out = append(out, map[string]any{"label": p["label"], "total": total, "delta": total - prev})
		prev = total
	}
	return out
}

func changeSeries(all []scanBundle) []map[string]any {
	byDomain := map[string][]scanBundle{}
	for _, b := range all {
		byDomain[b.Domain] = append(byDomain[b.Domain], b)
	}
	out := []map[string]any{}
	for dom, list := range byDomain {
		if len(list) < 2 {
			continue
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Entry.Time.Before(list[j].Entry.Time) })
		prev, cur := list[len(list)-2].Snap, list[len(list)-1].Snap
		d := diffOf(prev, cur)
		out = append(out, map[string]any{
			"domain": defang.Domain(dom), "when": list[len(list)-1].Entry.Time.UTC().Format(time.RFC3339),
			"new": len(d.NewHosts), "removed": len(d.RemovedHosts),
			"changed": len(d.Changes) + len(d.ApexChanges), "total": d.Total(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["when"].(string) > out[j]["when"].(string) })
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

func diffOf(old, cur *model.Snapshot) *model.Diff {
	if old == nil {
		return &model.Diff{}
	}
	return diff.Scan(old, cur)
}

// evidenceFor shapes the evidence explorer cards, including the raw recorded
// value and an explicit integrity state. All free text is defanged.
func evidenceFor(snap *model.Snapshot) []map[string]any {
	prov := evidence.FromSnapshot(snap)
	lin := evidence.BuildLineage(prov)
	parents := map[string][]string{}
	for _, edge := range lin.Edges {
		parents[edge.Child] = append(parents[edge.Child], edge.Parent)
	}
	rows := make([]map[string]any, 0, len(prov))
	for _, p := range prov {
		raw := p.OriginalValue
		if len(p.Metadata) > 0 {
			keys := []string{}
			for k := range p.Metadata {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				raw += " " + k + "=" + p.Metadata[k]
			}
		}
		sort.Strings(parents[p.ID])
		rows = append(rows, map[string]any{
			"id": p.ID, "kind": p.Category, "source": defang.Text(p.SourceName),
			"target": p.OriginalValue, "raw": defang.Text(raw),
			"fetched": p.CollectedAt.UTC().Format(time.RFC3339),
			"status":  string(p.Status), "sha256": p.ContentHash,
			"class": string(p.Class), "integrity": p.VerifyIntegrity(),
			"confidence": p.Confidence, "parents": strings.Join(parents[p.ID], ", "),
		})
	}
	sort.Slice(rows, func(i, j int) bool { return fmt.Sprint(rows[i]["id"]) < fmt.Sprint(rows[j]["id"]) })
	return rows
}

// ---- reports ------------------------------------------------------------------

func (s *Server) apiReports(w http.ResponseWriter, r *http.Request) {
	recs := s.reportRecords()
	q := r.URL.Query()
	if term := strings.ToLower(param(q, "q")); term != "" {
		filtered := []registry.Record{}
		for _, rec := range recs {
			if strings.Contains(strings.ToLower(rec.Target+" "+rec.ReportType+" "+rec.Title+" "+rec.UUID+" "+rec.Level), term) {
				filtered = append(filtered, rec)
			}
		}
		recs = filtered
	}
	if typ := param(q, "type"); typ != "" {
		filtered := []registry.Record{}
		for _, rec := range recs {
			if rec.ReportType == typ {
				filtered = append(filtered, rec)
			}
		}
		recs = filtered
	}
	sortField := param(q, "sort")
	if sortField == "" {
		sortField = "timestamp"
	}
	desc := strings.ToLower(param(q, "order")) != "asc"
	sort.SliceStable(recs, func(i, j int) bool {
		var less bool
		switch sortField {
		case "risk_score":
			less = recs[i].RiskScore < recs[j].RiskScore
		case "target":
			less = recs[i].Target < recs[j].Target
		case "report_type":
			less = recs[i].ReportType < recs[j].ReportType
		default:
			less = recs[i].Timestamp < recs[j].Timestamp
		}
		if desc {
			return !less
		}
		return less
	})
	page, per := pageParams(q)
	types := map[string]bool{}
	for _, rec := range recs {
		types[rec.ReportType] = true
	}
	out := map[string]any{
		"items": slicePage(recs, page, per), "types": sortedKeys(types),
	}
	for k, v := range pageMeta(page, per, len(recs)) {
		out[k] = v
	}
	writeJSON(w, out)
}

func sortedKeys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- single report (17 sections) ---------------------------------------------

func (s *Server) apiReportDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		s.apiReportMutate(w, r)
		return
	}
	b, err := s.bundleFrom(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	snap := b.Snap
	rec := registry.Record{}
	for _, x := range s.reportRecords() {
		if x.ScanID == b.Entry.ID {
			rec = x
			break
		}
	}
	if rec.UUID == "" {
		fp, _ := registry.Fingerprint(b.Entry.Path)
		rec = registry.Record{UUID: registry.UUIDForFingerprint(fp), Fingerprint: fp, ScanID: b.Entry.ID,
			Target: snap.Domain, ReportType: "attack-surface", Timestamp: snap.StartedAt.UTC().Format(time.RFC3339),
			RiskScore: riskOf(snap), Confidence: "moderate", Generator: product.Full}
	}

	summary, _, sErr := s.summaryFor(r)
	exec := map[string]any{}
	var timeline []map[string]any
	var recommendations []map[string]any
	if sErr == nil {
		exec = map[string]any{
			"heading": summary.Executive.Heading, "narrative": summary.Executive.Narrative,
			"integrity": summary.Executive.IntegrityStatus, "assessment": summary.FinalAssessment,
			"evidence_total": summary.Executive.TotalEvidence, "entities": summary.Executive.UniqueEntities,
			"sources": summary.Executive.SourcesUsed, "conflicts": summary.Executive.Conflicting,
		}
		for _, e := range summary.Timeline {
			timeline = append(timeline, map[string]any{"time": e.Time, "category": e.Category,
				"detail": e.Detail, "reference": e.Reference})
		}
		for _, rec := range summary.Recommendations {
			recommendations = append(recommendations, map[string]any{"title": rec.Title, "action": rec.Action, "status": rec.Status, "reason": rec.Reason})
		}
	}

	overrides := s.loadOverrides()
	rows := findingRows(b)
	for i := range rows {
		if ov, ok := overrides[rows[i].ID]; ok {
			rows[i].Status = ov["status"]
		}
	}

	cards := assetCards(b)
	providers := providersFor(b)
	notes := s.readNotes(b.Domain, b.Entry.ID)

	// Use the same honest view model as exported reports instead of hard-coded
	// "complete"/"ok" values, so a partial collection is never shown as clean.
	heroStatus, heroLevel, heroIntegrity := "unknown", "not computed", "not available"
	if sErr == nil {
		heroStatus = summary.Meta.Status
		heroLevel = summary.RiskLevel
		heroIntegrity = summary.Executive.IntegrityStatus
	}

	writeJSON(w, map[string]any{
		"meta": map[string]any{
			"id": b.Entry.ID, "uuid": rec.UUID, "fingerprint": rec.Fingerprint,
			"domain": defang.Domain(snap.Domain), "collected_at": b.Entry.Time.UTC().Format(time.RFC3339),
			"tool": snap.Tool, "report_type": rec.ReportType, "confidence": rec.Confidence,
			"branding": product.Branding("report"),
		},
		"hero": map[string]any{
			"target": defang.Domain(snap.Domain), "score": riskOf(snap),
			"level": strings.ToLower(heroLevel), "title": rec.Title,
			"subtitle": product.Tagline, "status": heroStatus,
			"started":   snap.StartedAt.UTC().Format(time.RFC3339),
			"finished":  snap.FinishedAt.UTC().Format(time.RFC3339),
			"integrity": heroIntegrity,
		},
		"executive_summary":     exec,
		"kpis":                  reportKPIs(b, cards),
		"topology":              topologyFor(b),
		"constellation":         constellationFor(b),
		"exposure_paths":        exposurePaths(b),
		"risk_distribution":     riskDistribution(b),
		"security_controls":     postureFor(b),
		"provider_intelligence": providers,
		"third_party_footprint": thirdParties(b, providers),
		"findings":              rows,
		"asset_inventory":       cards,
		"historical_changes":    changeFor(b, s.allScans()),
		"timeline":              timeline,
		"evidence_explorer":     evidenceRows(b),
		"analyst_notes":         notes,
		"executive_conclusion": map[string]any{
			"headline":        conclusionHeadline(riskOf(snap), heroStatus == "partial collection"),
			"text":            summary.FinalAssessment,
			"recommendations": recommendations,
			"caveats":         riskReportOf(snap).Incomplete,
		},
	})
}

func conclusionHeadline(score int, incomplete bool) string {
	switch {
	case score >= 75:
		return "Critical exposure requires immediate remediation"
	case score >= 50:
		return "Material exposure identified; prioritize remediation"
	case score >= 25:
		return "Moderate exposure; monitor and harden"
	default:
		if incomplete {
			return "No high-severity exposure observed in collected data; collection was incomplete"
		}
		return "No high-severity exposure observed in collected data"
	}
}

func reportKPIs(b scanBundle, cards []assetCard) []map[string]any {
	snap := b.Snap
	high, med := 0, 0
	for _, f := range snap.Findings {
		if f.Severity == model.SevHigh {
			high++
		} else if f.Severity == model.SevMedium {
			med++
		}
	}
	return []map[string]any{
		{"label": "Risk score", "value": fmt.Sprintf("%d/100", riskOf(snap)), "detail": strings.ToLower(riskReportOf(snap).Level), "tone": riskLevel(riskOf(snap))},
		{"label": "Assets", "value": len(cards), "detail": "discovered hosts", "tone": "info"},
		{"label": "High findings", "value": high, "detail": "require attention", "tone": "danger"},
		{"label": "Medium findings", "value": med, "detail": "scheduled review", "tone": "warning"},
		{"label": "Evidence", "value": len(snap.Evidence), "detail": "recorded observations", "tone": "success"},
		{"label": "Providers", "value": distinctProviders(snap), "detail": "inferred footprints", "tone": "accent"},
	}
}

func thirdParties(b scanBundle, providers []providerRow) []map[string]any {
	out := []map[string]any{}
	for _, p := range providers {
		if p.Name == "Unattributed" || p.Name == "External CNAME" {
			continue
		}
		out = append(out, map[string]any{
			"name": p.Name, "category": p.Type, "assets": p.Assets,
			"risk": p.Risk, "signals": p.Signals,
			"note": "Inferred from passive hints; not proof of ownership.",
		})
	}
	return out
}

func evidenceRows(b scanBundle) []map[string]any {
	prov := evidenceFor(b.Snap)
	for i := range prov {
		prov[i]["target"] = defang.Text(fmt.Sprint(prov[i]["target"]))
	}
	return prov
}

// ---- assets / findings / stats / providers ------------------------------------

func (s *Server) apiAssets(w http.ResponseWriter, r *http.Request) {
	b, err := s.bundleFrom(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	cards := assetCards(b)
	q := r.URL.Query()
	if status := param(q, "status"); status != "" {
		f := []assetCard{}
		for _, c := range cards {
			if c.Status == status {
				f = append(f, c)
			}
		}
		cards = f
	}
	if term := strings.ToLower(param(q, "q")); term != "" {
		f := []assetCard{}
		for _, c := range cards {
			if strings.Contains(strings.ToLower(c.Hostname+" "+c.Provider+" "+strings.Join(c.Technologies, " ")), term) {
				f = append(f, c)
			}
		}
		cards = f
	}
	page, per := pageParams(q)
	out := map[string]any{"items": slicePage(cards, page, per), "target": defang.Domain(b.Domain), "scan_id": b.Entry.ID}
	for k, v := range pageMeta(page, per, len(cards)) {
		out[k] = v
	}
	writeJSON(w, out)
}

func (s *Server) apiFindings(w http.ResponseWriter, r *http.Request) {
	b, err := s.bundleFrom(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	rows := findingRows(b)
	overrides := s.loadOverrides()
	for i := range rows {
		if ov, ok := overrides[rows[i].ID]; ok {
			rows[i].Status = ov["status"]
		}
	}
	q := r.URL.Query()
	if sev := param(q, "severity"); sev != "" {
		f := []findingRow{}
		for _, row := range rows {
			if row.Severity == sev {
				f = append(f, row)
			}
		}
		rows = f
	}
	if status := param(q, "status"); status != "" {
		f := []findingRow{}
		for _, row := range rows {
			if row.Status == status {
				f = append(f, row)
			}
		}
		rows = f
	}
	page, per := pageParams(q)
	out := map[string]any{"items": slicePage(rows, page, per), "target": defang.Domain(b.Domain)}
	for k, v := range pageMeta(page, per, len(rows)) {
		out[k] = v
	}
	writeJSON(w, out)
}

func (s *Server) apiStatistics(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, statsFor(s.allScans()))
}

func (s *Server) apiProviders(w http.ResponseWriter, r *http.Request) {
	b, err := s.bundleFrom(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	writeJSON(w, map[string]any{"target": defang.Domain(b.Domain), "providers": providersFor(b)})
}

// ---- search -------------------------------------------------------------------

type searchHit struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
	Domain   string `json:"domain"`
	Href     string `json:"href"`
	Score    int    `json:"score"`
}

func (s *Server) apiSearch(w http.ResponseWriter, r *http.Request) {
	term := strings.ToLower(strings.TrimSpace(param(r.URL.Query(), "q")))
	if len(term) < 2 {
		writeJSON(w, map[string]any{"query": term, "results": []searchHit{}, "total": 0, "hint": "Enter at least 2 characters."})
		return
	}
	all := s.allScans()
	hits := []searchHit{}
	add := func(typ, id, title, subtitle, dom, href string) {
		if strings.Contains(strings.ToLower(title+" "+subtitle+" "+dom), term) {
			hits = append(hits, searchHit{typ, id, defang.Text(title), defang.Text(subtitle), defang.Domain(dom), href, 1})
		}
	}
	for _, rec := range s.reportRecords() {
		add("report", rec.UUID, rec.Title, rec.ReportType+" · "+rec.Level, rec.Target,
			"/?domain="+rec.Target+"&id="+rec.ScanID+"#report")
	}
	for _, b := range all {
		for _, c := range assetCards(b) {
			add("asset", c.ID, c.Hostname, c.Provider+" · "+c.Status, b.Domain,
				"/?domain="+b.Domain+"&id="+b.Entry.ID+"#assets")
		}
		for _, f := range findingRows(b) {
			add("finding", f.ID, f.Title, f.Severity+" · "+f.Asset, b.Domain,
				"/?domain="+b.Domain+"&id="+b.Entry.ID+"#findings")
		}
		for _, p := range providersFor(b) {
			add("provider", p.Name, p.Name, p.Type+" · "+fmt.Sprint(p.Assets)+" assets", b.Domain,
				"/?domain="+b.Domain+"&id="+b.Entry.ID+"#providers")
		}
		for _, e := range evidenceFor(b.Snap) {
			add("evidence", fmt.Sprint(e["id"]), fmt.Sprint(e["source"]), fmt.Sprint(e["kind"]), b.Domain,
				"/?domain="+b.Domain+"&id="+b.Entry.ID+"#evidence")
		}
		// certificates and DNS records are represented as evidence kinds
		for _, a := range b.Snap.Assets {
			if a.CT != nil {
				add("certificate", a.Name, defang.Domain(a.Name), "Certificate Transparency", b.Domain,
					"/?domain="+b.Domain+"&id="+b.Entry.ID+"#assets")
			}
			if len(a.DNS.IPs()) > 0 || a.DNS.CNAME != "" {
				add("dns_record", a.Name, defang.Domain(a.Name), "DNS observations", b.Domain,
					"/?domain="+b.Domain+"&id="+b.Entry.ID+"#topology")
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Title < hits[j].Title })
	if len(hits) > 100 {
		hits = hits[:100]
	}
	groups := map[string]int{}
	for _, h := range hits {
		groups[h.Type]++
	}
	writeJSON(w, map[string]any{"query": term, "results": hits, "total": len(hits), "groups": groups})
}

// ---- constellation ------------------------------------------------------------

func (s *Server) apiConstellation(w http.ResponseWriter, r *http.Request) {
	b, err := s.bundleFrom(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	writeJSON(w, constellationFor(b))
}

func (s *Server) apiPosture(w http.ResponseWriter, r *http.Request) {
	b, err := s.bundleFrom(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	controls := postureFor(b)
	pass, warn, failCount, unknown := 0, 0, 0, 0
	for _, c := range controls {
		switch c.Status {
		case "pass":
			pass++
		case "warning":
			warn++
		case "fail":
			failCount++
		default:
			unknown++
		}
	}
	writeJSON(w, map[string]any{"target": defang.Domain(b.Domain), "controls": controls,
		"summary": map[string]any{"pass": pass, "warning": warn, "fail": failCount, "unknown": unknown}})
}

func (s *Server) apiCharts(w http.ResponseWriter, r *http.Request) {
	b, err := s.bundleFrom(r)
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	snap := b.Snap
	cats := map[string]int{}
	for _, f := range snap.Findings {
		cats[f.Category]++
	}
	radar := []map[string]any{}
	for _, axis := range []struct{ label, category string }{
		{"Exposure", "exposure"}, {"Mail", "mail"}, {"Certificates", "certificate"},
		{"Lookalikes", "lookalike"}, {"Leaks", "leak"}, {"Providers", "provider"},
	} {
		value := 0
		for k, v := range cats {
			if strings.Contains(strings.ToLower(k), axis.category) {
				value += v * 12
			}
		}
		if value > 100 {
			value = 100
		}
		radar = append(radar, map[string]any{"label": axis.label, "value": value})
	}
	ring := map[string]any{"score": riskOf(snap), "level": strings.ToLower(riskReportOf(snap).Level)}
	discovery := map[string]int{}
	for _, e := range snap.Evidence {
		discovery[e.FetchedAt.UTC().Format("2006-01-02")]++
	}
	discoveryKeys := []string{}
	for k := range discovery {
		discoveryKeys = append(discoveryKeys, k)
	}
	sort.Strings(discoveryKeys)
	disc := []map[string]any{}
	for _, k := range discoveryKeys {
		disc = append(disc, map[string]any{"label": k, "value": discovery[k]})
	}
	sev := map[string]int{"high": 0, "medium": 0, "low": 0}
	for _, f := range snap.Findings {
		sev[strings.ToLower(f.Severity)]++
	}
	providers := providersFor(b)
	provBars := []map[string]any{}
	for i, p := range providers {
		provBars = append(provBars, map[string]any{"label": p.Name, "value": p.Assets, "color": i%5 + 1})
	}
	writeJSON(w, map[string]any{
		"risk_radar": radar, "risk_ring": ring, "provider_breakdown": provBars,
		"attack_surface_growth": growthSeries(allForDomain(s.allScans(), b.Domain)),
		"asset_trend":           trendSeries(allForDomain(s.allScans(), b.Domain)),
		"discovery_timeline":    disc,
		"threat_trend":          []map[string]any{{"label": "current", "high": sev["high"], "medium": sev["medium"], "low": sev["low"]}},
	})
}

func (s *Server) apiHistory(w http.ResponseWriter, r *http.Request) {
	all := s.allScans()
	if dom := param(r.URL.Query(), "domain"); dom != "" {
		all = allForDomain(all, dom)
	}
	items := []map[string]any{}
	for _, b := range all {
		items = append(items, map[string]any{
			"id": b.Entry.ID, "domain": defang.Domain(b.Domain), "time": b.Entry.Time.UTC().Format(time.RFC3339),
			"risk": riskOf(b.Snap), "level": strings.ToLower(riskReportOf(b.Snap).Level),
			"assets": len(b.Snap.Assets), "findings": len(b.Snap.Findings), "evidence": len(b.Snap.Evidence),
		})
	}
	writeJSON(w, map[string]any{"items": items, "total": len(items)})
}

// ---- audit / plugins ----------------------------------------------------------

func (s *Server) apiAudit(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(s.ReportsDir, "evidence", "audit-log.jsonl")
	b, _ := os.ReadFile(path)
	items := []map[string]any{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) == nil {
			items = append(items, ev)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["timestamp"]) > fmt.Sprint(items[j]["timestamp"])
	})
	page, per := pageParams(r.URL.Query())
	out := map[string]any{"items": slicePage(items, page, per), "append_only": true}
	for k, v := range pageMeta(page, per, len(items)) {
		out[k] = v
	}
	writeJSON(w, out)
}

func (s *Server) apiPlugins(w http.ResponseWriter, r *http.Request) {
	builtin := []map[string]any{
		{"id": "core.discovery", "name": "Attack Surface Discovery", "type": "collector", "status": "active"},
		{"id": "core.dns", "name": "DNS Intelligence", "type": "collector", "type_detail": "passive", "status": "active"},
		{"id": "core.certificates", "name": "Certificate Intelligence", "type": "collector", "status": "active"},
		{"id": "core.risk", "name": "Risk Analytics", "type": "analyzer", "status": "active"},
		{"id": "core.constellation", "name": "Attack Surface Constellation", "type": "ui-widget", "status": "active"},
		{"id": "core.export", "name": "Multi-format Export", "type": "exporter", "status": "active"},
	}
	plugins := []map[string]any{}
	root := filepath.Join(s.WorkspaceDir(), "plugins")
	des, _ := os.ReadDir(root)
	for _, de := range des {
		if !de.IsDir() || strings.HasPrefix(de.Name(), ".") {
			continue
		}
		entry := map[string]any{"id": de.Name(), "status": "discovered", "path": "plugins/" + de.Name()}
		if mb, err := os.ReadFile(filepath.Join(root, de.Name(), "plugin.json")); err == nil {
			var manifest map[string]any
			if json.Unmarshal(mb, &manifest) == nil {
				entry["manifest"] = manifest
				entry["status"] = "registered"
			}
		}
		plugins = append(plugins, entry)
	}
	writeJSON(w, map[string]any{"builtin": builtin, "plugins": plugins,
		"capabilities": []string{"collector", "analyzer", "exporter", "detector", "ui-widget"},
		"dir":          "plugins/", "hot_drop": true})
}

// WorkspaceDir resolves the OSINTMAP workspace root from the reports dir.
func (s *Server) WorkspaceDir() string {
	if s.ReportsDir == "" {
		return "."
	}
	abs, err := filepath.Abs(s.ReportsDir)
	if err != nil {
		return "."
	}
	return filepath.Dir(abs)
}
