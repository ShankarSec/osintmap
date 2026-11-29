package web

// Local-only mutating endpoints for the platform edition. Every mutation is
// audited and writes inside the OSINTMAP workspace. The same-origin header is
// verified here as defence in depth on top of the global guard.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"osintmap/internal/api"
	"osintmap/internal/defang"
	"osintmap/internal/domain"
	"osintmap/internal/fsutil"
	"osintmap/internal/logger"
	"osintmap/internal/model"
	"osintmap/internal/pdf"
	"osintmap/internal/product"
	"osintmap/internal/registry"
	"osintmap/internal/report"
	"osintmap/internal/scan"
	"osintmap/internal/store"
)

func (s *Server) requireCSRF(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-OSINTMAP-CSRF") != "1" {
		_ = s.recordAudit("request.csrf", r.URL.Path, "denied", "missing same-origin header")
		api.WriteError(w, http.StatusForbidden, api.CodeCSRFFailed, "missing same-origin header")
		return false
	}
	return true
}

// auditAttempt writes a durable intent record before any state changes. If the
// audit destination is unavailable the operation must not start.
func (s *Server) auditAttempt(w http.ResponseWriter, action, target, detail string) bool {
	if err := s.recordAudit(action, target, "attempt", detail); err != nil {
		api.WriteError(w, http.StatusInternalServerError, api.CodeAuditFailed, "audit write failed; operation aborted")
		return false
	}
	return true
}

func auditRollbackFailed(w http.ResponseWriter) {
	api.WriteError(w, http.StatusInternalServerError, api.CodeAuditFailed, "audit write failed; operation rolled back")
}

func decodeBody(r *http.Request, dst any) error {
	// Reject oversized bodies instead of silently truncating them: a truncated
	// JSON object would otherwise fail late with a confusing parse error.
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject trailing values so a second object cannot hide a different request.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

// ---- notes --------------------------------------------------------------------

type analystNote struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Author    string `json:"author"`
	Role      string `json:"role"`
	Target    string `json:"target"`
	ScanID    string `json:"scan_id"`
	Kind      string `json:"kind"`
	Text      string `json:"text"`
}

func (s *Server) notesPath() string { return filepath.Join(s.ReportsDir, "historical", "notes.jsonl") }

func (s *Server) readNotes(target, scanID string) []analystNote {
	b, _ := os.ReadFile(s.notesPath())
	out := []analystNote{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var n analystNote
		if json.Unmarshal([]byte(line), &n) != nil {
			continue
		}
		if target != "" && n.Target != target {
			continue
		}
		if scanID != "" && n.ScanID != scanID && n.ScanID != "" {
			continue
		}
		out = append(out, n)
	}
	return out
}

func (s *Server) apiNotes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"notes": s.readNotes(param(r.URL.Query(), "domain"), param(r.URL.Query(), "id"))})
	case http.MethodPost:
		if !s.requireCSRF(w, r) {
			return
		}
		var body struct {
			Domain string `json:"domain"`
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			Text   string `json:"text"`
		}
		if err := decodeBody(r, &body); err != nil {
			fail(w, 400, "invalid JSON body")
			return
		}
		text := strings.TrimSpace(body.Text)
		if len(text) < 2 || len(text) > 8000 {
			fail(w, 422, "note must be 2-8000 characters")
			return
		}
		target := body.Domain
		if target != "" {
			d, err := domain.Normalize(target)
			if err != nil {
				fail(w, 422, "invalid domain")
				return
			}
			target = d
		}
		kind := body.Kind
		if kind == "" {
			kind = "observation"
		}
		n := analystNote{
			ID: fmt.Sprintf("NOTE-%d", time.Now().UnixNano()), Timestamp: time.Now().UTC().Format(time.RFC3339),
			Author: "local-operator", Role: string(s.role()), Target: target, ScanID: body.ID,
			Kind: kind, Text: text,
		}
		path := s.notesPath()
		var prevSize int64
		if st, err := os.Stat(path); err == nil {
			prevSize = st.Size()
		}
		if !s.auditAttempt(w, "note.create", target, n.ID) {
			return
		}
		s.appendMu.Lock()
		_ = os.MkdirAll(filepath.Dir(path), fsutil.DirMode)
		b, _ := json.Marshal(n)
		var appendErr error
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fsutil.FileMode); err == nil {
			_, appendErr = f.Write(append(b, '\n'))
			if appendErr == nil {
				appendErr = f.Sync()
			}
			_ = f.Close()
		} else {
			appendErr = err
		}
		s.appendMu.Unlock()
		if appendErr != nil {
			fail(w, 500, "could not persist note")
			return
		}
		if err := s.recordAudit("note.create", target, "success", n.ID); err != nil {
			_ = os.Truncate(path, prevSize)
			auditRollbackFailed(w)
			return
		}
		writeJSON(w, map[string]any{"note": n})
	default:
		fail(w, 405, "method not allowed")
	}
}

// ---- finding overrides --------------------------------------------------------

// atomicWrite publishes a complete file before it becomes visible, so a crash
// cannot leave a truncated override map that silently drops earlier decisions.
func atomicWrite(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), fsutil.DirMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mut-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(fsutil.FileMode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *Server) overridesPath() string {
	return filepath.Join(s.ReportsDir, "attack-surface", "finding-overrides.json")
}

func (s *Server) loadOverrides() map[string]map[string]string {
	b, err := os.ReadFile(s.overridesPath())
	if err != nil {
		return map[string]map[string]string{}
	}
	out := map[string]map[string]string{}
	if json.Unmarshal(b, &out) != nil {
		return map[string]map[string]string{}
	}
	return out
}

func (s *Server) apiFindingMutate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		fail(w, 405, "method not allowed")
		return
	}
	if !s.requireCSRF(w, r) {
		return
	}
	var body struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := decodeBody(r, &body); err != nil {
		fail(w, 400, "invalid JSON body")
		return
	}
	if !safeNameRe.MatchString(body.ID) {
		fail(w, 422, "invalid finding id")
		return
	}
	switch body.Status {
	case "open", "in-progress", "accepted-risk", "resolved":
	default:
		fail(w, 422, "invalid status")
		return
	}
	if !s.auditAttempt(w, "finding.update", body.ID, body.Status) {
		return
	}
	prev, _ := os.ReadFile(s.overridesPath())
	s.overrideMu.Lock()
	all := s.loadOverrides()
	all[body.ID] = map[string]string{"status": body.Status, "note": body.Note,
		"updated": time.Now().UTC().Format(time.RFC3339)}
	b, err := json.MarshalIndent(all, "", "  ")
	if err == nil {
		err = atomicWrite(s.overridesPath(), append(b, '\n'))
	}
	s.overrideMu.Unlock()
	if err != nil {
		fail(w, 500, "could not persist update")
		return
	}
	if err := s.recordAudit("finding.update", body.ID, "success", body.Status); err != nil {
		if prev != nil {
			_ = atomicWrite(s.overridesPath(), prev)
		}
		auditRollbackFailed(w)
		return
	}
	writeJSON(w, map[string]any{"id": body.ID, "status": body.Status, "note": body.Note})
}

// ---- report archive -----------------------------------------------------------

func (s *Server) apiReportMutate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		fail(w, 405, "method not allowed")
		return
	}
	if !s.requireCSRF(w, r) {
		return
	}
	var body struct {
		UUID   string `json:"uuid"`
		ScanID string `json:"scan_id"`
		Target string `json:"target"`
	}
	if err := decodeBody(r, &body); err != nil {
		fail(w, 400, "invalid JSON body")
		return
	}
	if body.UUID == "" && body.ScanID == "" && body.Target == "" {
		fail(w, 422, "uuid, scan_id or target is required")
		return
	}
	recs, _ := registry.Load(s.ReportsDir)
	found := registry.Record{}
	for _, rec := range recs {
		if (body.UUID != "" && rec.UUID == body.UUID) || (body.ScanID != "" && rec.ScanID == body.ScanID) ||
			(body.Target != "" && rec.Target == body.Target && found.Target == "") {
			found = rec
		}
	}
	if found.UUID == "" && (body.ScanID != "" || body.Target != "") {
		found = registry.Record{ScanID: body.ScanID, Target: body.Target}
	}
	if found.UUID == "" && body.UUID != "" {
		fail(w, 404, "report not found")
		return
	}
	if !s.auditAttempt(w, "report.archive", coalesce(found.Target, body.Target), "requested") {
		return
	}
	archived, rel := false, ""
	srcDone, dstDone := "", ""
	if safeNameRe.MatchString(found.Target) && safeNameRe.MatchString(found.ScanID) && found.ScanID != "" {
		candidates := []string{
			filepath.Join(s.ReportsDir, "domains", found.Target, found.ScanID),
			filepath.Join(s.ReportsDir, found.Target, found.ScanID),
		}
		for _, src := range candidates {
			if st, err := os.Stat(src); err == nil && st.IsDir() {
				dst := filepath.Join(s.ReportsDir, "archived", found.Target+"-"+found.ScanID)
				if _, err := os.Stat(dst); err == nil {
					dst = dst + "-" + fmt.Sprint(time.Now().Unix())
				}
				if err := os.Rename(src, dst); err == nil {
					archived, rel = true, "archived/"+filepath.Base(dst)
					srcDone, dstDone = src, dst
					break
				}
			}
		}
	}
	if err := s.recordAudit("report.archive", coalesce(found.Target, body.Target), "success", fmt.Sprint("archived=", archived)); err != nil {
		if srcDone != "" {
			_ = os.Rename(dstDone, srcDone)
		}
		auditRollbackFailed(w)
		return
	}
	writeJSON(w, map[string]any{"archived": archived, "path": rel,
		"note": "History metadata is retained; only report artifacts are moved to reports/archived/."})
}

func coalesce(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---- scan trigger -------------------------------------------------------------

func (s *Server) apiScanRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, 405, "method not allowed")
		return
	}
	if !s.requireCSRF(w, r) {
		return
	}
	var body struct {
		Domain     string   `json:"domain"`
		Sources    []string `json:"sources"`
		Lookalikes bool     `json:"lookalikes"`
		Leaks      bool     `json:"leaks"`
		NoCache    bool     `json:"no_cache"`
	}
	if err := decodeBody(r, &body); err != nil {
		fail(w, 400, "invalid JSON body")
		return
	}
	dom, err := domain.Normalize(body.Domain)
	if err != nil {
		fail(w, 422, "invalid domain")
		return
	}
	// One active collection per target. The lock is released on every exit.
	release, ok := s.Locker.TryLock("scan:"+dom, 90*time.Second)
	if !ok {
		api.WriteError(w, http.StatusConflict, api.CodeConflict, "a scan for this target is already running")
		return
	}
	defer release()
	if !s.auditAttempt(w, "scan.start", dom, "requested") {
		return
	}
	// Use the configuration resolved at UI startup. Reloading from the
	// process working directory would let a dropped osintmap.json silently
	// change resolver, leak providers and output paths for a web scan.
	cfg := s.Cfg
	cfg.Clamp()
	if len(body.Sources) > 0 {
		cfg.Sources = body.Sources
	}
	log := logger.New(logger.Quiet, io.Discard, io.Discard)
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	res, err := scan.Run(ctx, scan.Env{Cfg: cfg, Log: log}, scan.Options{
		Domain: dom, Sources: cfg.Sources, Lookalikes: body.Lookalikes,
		Leaks: body.Leaks, NoCache: body.NoCache,
	})
	if err != nil {
		_ = s.recordAudit("scan.start", dom, "failed", "scan failed")
		fail(w, 500, "scan failed")
		return
	}
	e, err := s.Store.SaveScan(res.Snapshot)
	if err != nil {
		_ = s.recordAudit("scan.start", dom, "failed", "save failed")
		fail(w, 500, "could not save scan")
		return
	}
	s.registerAll([]scanBundle{{Domain: dom, Entry: e, Snap: res.Snapshot}})
	if err := s.recordAudit("scan.start", dom, "success", e.ID); err != nil {
		_ = os.Remove(e.Path)
		auditRollbackFailed(w)
		return
	}
	writeJSON(w, map[string]any{
		"id": e.ID, "target": defang.Domain(dom), "assets": len(res.Snapshot.Assets),
		"findings": len(res.Snapshot.Findings), "evidence": len(res.Snapshot.Evidence),
		"risk": riskOf(res.Snapshot), "status": "registered",
	})
}

// ---- export engine ------------------------------------------------------------

func (s *Server) apiExportRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, 405, "method not allowed")
		return
	}
	if !s.requireCSRF(w, r) {
		return
	}
	var body struct {
		Domain string `json:"domain"`
		ID     string `json:"id"`
		Format string `json:"format"`
	}
	if err := decodeBody(r, &body); err != nil {
		fail(w, 400, "invalid JSON body")
		return
	}
	format := strings.ToLower(body.Format)
	if !map[string]bool{"html": true, "pdf": true, "csv": true, "json": true, "markdown": true, "md": true}[format] {
		fail(w, 422, "unsupported format")
		return
	}
	b, err := s.bundleFromBody(body.Domain, body.ID)
	if err != nil {
		// Do not reflect parser/internal errors back to the dashboard user.
		fail(w, 404, "report not found")
		return
	}
	data, ext, err := renderExport(b, format)
	if err != nil {
		fail(w, 500, "export failed")
		return
	}
	name := b.Domain + "-" + b.Entry.ID + "." + ext
	if !safeNameRe.MatchString(name) {
		fail(w, 422, "invalid export name")
		return
	}
	if !s.auditAttempt(w, "export.create", b.Domain, format) {
		return
	}
	dir := filepath.Join(s.ReportsDir, "exports")
	if err := os.MkdirAll(dir, fsutil.DirMode); err != nil {
		fail(w, 500, "could not create export directory")
		return
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, fsutil.FileMode); err != nil {
		fail(w, 500, "could not write export")
		return
	}
	if err := s.recordAudit("export.create", b.Domain, "success", fmt.Sprintf("%s (%d bytes)", format, len(data))); err != nil {
		_ = os.Remove(path)
		auditRollbackFailed(w)
		return
	}
	writeJSON(w, map[string]any{
		"format": format, "file": name, "path": "exports/" + name, "bytes": len(data),
		"branding": product.Branding("export"), "download_url": "/api/export/file?name=" + name,
	})
}

func (s *Server) bundleFromBody(dom, id string) (scanBundle, error) {
	// Encode query parameters: concatenating raw JSON fields allowed "&" or
	// "#" in a domain to inject or override the id parameter.
	q := url.Values{}
	q.Set("domain", dom)
	q.Set("id", id)
	req, err := http.NewRequest(http.MethodGet, "/?"+q.Encode(), nil)
	if err != nil {
		return scanBundle{}, fmt.Errorf("invalid report request")
	}
	return s.bundleFrom(req)
}

func (s *Server) apiExportFile(w http.ResponseWriter, r *http.Request) {
	name := param(r.URL.Query(), "name")
	if !safeNameRe.MatchString(name) || strings.Contains(name, "..") {
		fail(w, 400, "invalid file name")
		return
	}
	path := filepath.Join(s.ReportsDir, "exports", name)
	b, err := os.ReadFile(path)
	if err != nil {
		fail(w, 404, "export not found")
		return
	}
	switch {
	case strings.HasSuffix(name, ".pdf"):
		w.Header().Set("Content-Type", "application/pdf")
	case strings.HasSuffix(name, ".csv"):
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	case strings.HasSuffix(name, ".json"):
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	case strings.HasSuffix(name, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	_, _ = w.Write(b)
}

func exportDoc(b scanBundle) map[string]any {
	snap := b.Snap
	return map[string]any{
		"product": map[string]any{"name": product.Name, "tagline": product.Tagline, "version": product.Version,
			"branding": product.Branding("export")},
		"report": map[string]any{"id": b.Entry.ID, "target": defang.Domain(snap.Domain),
			"generated": time.Now().UTC().Format(time.RFC3339), "risk": riskOf(snap),
			"level": strings.ToLower(riskReportOf(snap).Level)},
		"assets": assetCards(b), "findings": findingRows(b),
		"providers": providersFor(b), "posture": postureFor(b),
		"evidence": evidenceFor(b.Snap), "timeline": map[string]any{"events": len(snap.Evidence)},
	}
}

func renderExport(b scanBundle, format string) ([]byte, string, error) {
	doc := exportDoc(b)
	switch format {
	case "json":
		out, err := json.MarshalIndent(doc, "", "  ")
		return append(out, '\n'), "json", err
	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"section", "id", "field", "value", "detail"})
		for _, a := range assetCards(b) {
			_ = w.Write([]string{csvSafe("asset"), csvSafe(a.ID), csvSafe("hostname"), csvSafe(a.Hostname), csvSafe(a.Provider)})
			_ = w.Write([]string{csvSafe("asset"), csvSafe(a.ID), csvSafe("risk"), csvSafe(fmt.Sprint(a.Risk)), csvSafe(a.Level)})
		}
		for _, f := range findingRows(b) {
			_ = w.Write([]string{csvSafe("finding"), csvSafe(f.ID), csvSafe(f.Severity), csvSafe(f.Title), csvSafe(f.Asset)})
		}
		for _, p := range providersFor(b) {
			_ = w.Write([]string{csvSafe("provider"), csvSafe(p.Name), csvSafe(p.Type), csvSafe(fmt.Sprint(p.Assets)), csvSafe(fmt.Sprint(p.Risk))})
		}
		_ = w.Write([]string{csvSafe("footer"), csvSafe("branding"), csvSafe("export"), csvSafe(product.Branding("export")), ""})
		w.Flush()
		return buf.Bytes(), "csv", w.Error()
	case "markdown", "md":
		var sb strings.Builder
		sb.WriteString("# " + product.Name + " — Attack Surface Intelligence Report\n\n")
		sb.WriteString("*" + product.Tagline + "*\n\n")
		rep := doc["report"].(map[string]any)
		fmt.Fprintf(&sb, "**Target:** %s  \n**Scan:** %s  \n**Risk:** %v/100 (%v)  \n**Generated:** %v\n\n",
			rep["target"], rep["id"], rep["risk"], rep["level"], rep["generated"])
		sb.WriteString("## Executive Summary\n\n")
		sb.WriteString("This report summarises passive observations recorded by " + product.Name + ". Scores are explainable heuristics, not proof of compromise.\n\n")
		sb.WriteString("## Findings\n\n")
		for _, f := range findingRows(b) {
			fmt.Fprintf(&sb, "- **%s** · %s · %s — %s\n", strings.ToUpper(f.Severity), f.ID, defang.Domain(f.Asset), defang.Text(f.Title))
		}
		sb.WriteString("\n## Asset Inventory\n\n")
		for _, a := range assetCards(b) {
			fmt.Fprintf(&sb, "- **%s** · %s · risk %d · %s\n", a.Hostname, a.Provider, a.Risk, a.Status)
		}
		fmt.Fprintf(&sb, "\n---\n\n%s\n", product.Branding("export"))
		return []byte(sb.String()), "md", nil
	case "html":
		var sb strings.Builder
		sb.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
		sb.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
		sb.WriteString("<title>" + product.Name + " — Attack Surface Intelligence Report</title>")
		sb.WriteString("<style>body{margin:0;background:#0a1120;color:#e2ecf7;font:14px/1.6 system-ui,sans-serif}")
		sb.WriteString(".wrap{max-width:960px;margin:0 auto;padding:40px 24px}")
		sb.WriteString("h1{letter-spacing:.04em}h2{margin-top:36px;color:#2dd4bf}")
		sb.WriteString(".card{background:#0f1a2e;border:1px solid #243450;border-radius:12px;padding:16px;margin:10px 0}")
		sb.WriteString("code{color:#4d9fff}.foot{margin-top:40px;color:#93a4bd;border-top:1px solid #243450;padding-top:14px}</style></head><body><div class=\"wrap\">")
		sb.WriteString("<h1>" + product.Name + "</h1><p>" + product.Tagline + "</p>")
		rep := doc["report"].(map[string]any)
		fmt.Fprintf(&sb, "<div class=\"card\"><b>Target:</b> %v &nbsp; <b>Scan:</b> %v &nbsp; <b>Risk:</b> %v/100 (%v)</div>",
			htmlEsc(fmt.Sprint(rep["target"])), htmlEsc(fmt.Sprint(rep["id"])), rep["risk"], htmlEsc(fmt.Sprint(rep["level"])))
		sb.WriteString("<h2>Findings</h2>")
		for _, f := range findingRows(b) {
			fmt.Fprintf(&sb, "<div class=\"card\"><b>%s</b> · <code>%s</code> · %s<br>%s</div>",
				htmlEsc(strings.ToUpper(f.Severity)), htmlEsc(f.ID), htmlEsc(f.Asset), htmlEsc(f.Title))
		}
		sb.WriteString("<h2>Asset Inventory</h2>")
		for _, a := range assetCards(b) {
			fmt.Fprintf(&sb, "<div class=\"card\"><code>%s</code> · %s · risk %d</div>", htmlEsc(a.Hostname), htmlEsc(a.Provider), a.Risk)
		}
		fmt.Fprintf(&sb, "<div class=\"foot\">%s</div></div></body></html>", htmlEsc(product.Branding("export")))
		return []byte(sb.String()), "html", nil
	case "pdf":
		d := pdf.New(product.Name+" — Attack Surface Intelligence Report", product.Branding("export"))
		rep := doc["report"].(map[string]any)
		d.Cover(product.Name, product.Tagline, [][2]string{
			{"Target", fmt.Sprint(rep["target"])}, {"Scan", fmt.Sprint(rep["id"])},
			{"Risk", fmt.Sprintf("%v/100 (%v)", rep["risk"], rep["level"])},
			{"Generated", fmt.Sprint(rep["generated"])},
		})
		d.Section("Executive Summary")
		d.Para("This report summarises passive observations recorded by " + product.Name +
			". Scores are explainable heuristics derived from recorded evidence, not proof of compromise.")
		d.Section("Findings")
		rows := [][]string{}
		for _, f := range findingRows(b) {
			rows = append(rows, []string{strings.ToUpper(f.Severity), f.ID, f.Asset, f.Title})
		}
		if len(rows) > 0 {
			d.Table([]pdf.Col{{Title: "Severity", Weight: 1}, {Title: "ID", Weight: 1.4, Mono: true},
				{Title: "Asset", Weight: 2, Mono: true}, {Title: "Finding", Weight: 3}}, rows)
		} else {
			d.Para("No findings recorded in this scan.")
		}
		d.Section("Asset Inventory")
		arows := [][]string{}
		for _, a := range assetCards(b) {
			arows = append(arows, []string{a.Hostname, a.Provider, fmt.Sprint(a.Risk), a.Status})
		}
		if len(arows) > 0 {
			d.Table([]pdf.Col{{Title: "Host", Weight: 3, Mono: true}, {Title: "Provider", Weight: 2},
				{Title: "Risk", Weight: 1}, {Title: "Status", Weight: 1}}, arows)
		}
		return d.Bytes(), "pdf", nil
	}
	return nil, "", fmt.Errorf("unsupported format")
}

// csvSafe delegates to the single shared sanitiser used by the report
// exporter so web exports and file exports cannot diverge.
func csvSafe(s string) string { return report.CSVSafe(s) }

func htmlEsc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&#39;")
	return r.Replace(s)
}

// keep model imported for type clarity in export helpers on older toolchains
var _ = model.SevHigh
var _ = store.KindScan
