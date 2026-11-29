// Package web serves the offline, local-only UI: everything (HTML, CSS, JS,
// the graph renderer) is compiled into the binary with go:embed, nothing is
// loaded from a CDN, and the server only ever listens on 127.0.0.1.
package web

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"osintmap/internal/api"
	"osintmap/internal/apiv2"
	"osintmap/internal/audit"
	"osintmap/internal/config"
	"osintmap/internal/defang"
	"osintmap/internal/diff"
	"osintmap/internal/domain"
	"osintmap/internal/email"
	"osintmap/internal/graph"
	"osintmap/internal/middleware"
	"osintmap/internal/model"
	"osintmap/internal/ratelimit"
	"osintmap/internal/rbac"
	"osintmap/internal/score"
	"osintmap/internal/store"
)

//go:embed static
var staticFS embed.FS

// DefaultGraphLimit caps the first graph render so huge domains never freeze the browser.
const DefaultGraphLimit = 200

// MaxGraphNodes is the hard ceiling even when the user expands the graph.
const MaxGraphNodes = 1500

var runNameRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_\d{4}(-\d+)?$`)

// Server holds the data locations and the security services installed at
// startup. Role is resolved from local configuration by the CLI; requests
// never supply it.
type Server struct {
	Store      store.Store
	ReportsDir string
	Port       int
	Role       rbac.Role
	// Cfg is the configuration resolved at startup. Request handlers must use
	// it instead of reloading config from the process working directory.
	Cfg config.Config

	Limiter *ratelimit.Limiter
	Locker  *ratelimit.Locker
	Audit   *audit.Engine

	rowMu      sync.Mutex // serialises /api/domains so concurrent refreshes share one pass
	overrideMu sync.Mutex // serialises finding-override read/modify/write
	appendMu   sync.Mutex // serialises append-only JSONL writes (notes)
	rows       map[string]cachedRow
}

// role returns the configured role. The zero value is treated as the local
// single-user default (Admin); every request still goes through server-side
// enforcement rather than trusting a header.
func (s *Server) role() rbac.Role {
	if s.Role == "" {
		return rbac.RoleAdmin
	}
	if !s.Role.Valid() {
		return rbac.RoleViewer
	}
	return s.Role
}

// ensureSecurity lazily initialises the Sprint 0 services. Constructing a
// Server by hand (as the tests do) therefore still gets full enforcement.
func (s *Server) ensureSecurity() {
	if s.Limiter == nil {
		g, u, sc := ratelimit.DefaultLimits()
		s.Limiter = ratelimit.New(g, u, sc)
	}
	if s.Locker == nil {
		s.Locker = ratelimit.NewLocker()
	}
	if s.Audit == nil {
		s.Audit = audit.New(filepath.Join(s.ReportsDir, "evidence", "audit-log.jsonl"))
		s.Audit.SetIdentity("local-operator", string(s.role()))
	}
}

// cachedRow remembers a domain summary until the snapshot file changes, so the
// dashboard does not re-parse every domain's full snapshot on each refresh.
type cachedRow struct {
	size int64
	mod  time.Time
	row  domainRow
}

// Handler returns the HTTP handler (exported for tests). Every /api route is
// wrapped by the central RBAC gate; the role placed in the request context is
// derived from server configuration in ensureSecurity, never from the request.
func (s *Server) Handler() http.Handler {
	s.ensureSecurity()
	mux := http.NewServeMux()
	sub, _ := fs.Sub(staticFS, "static")
	route(mux, "/", nil, http.FileServer(http.FS(sub)).ServeHTTP)
	route(mux, "/theme.css", nil, s.apiThemeCSS)

	// Versioned, read-only API v2. The global guard already applies RBAC,
	// rate limits, CSRF and host checks; v2 itself rejects mutating methods.
	v2 := &apiv2.Server{Provider: v2Provider{s: s}}
	route(mux, "/api/v2/", []rbac.Permission{rbac.PermReportRead}, v2.Handler().ServeHTTP)

	route(mux, "/api/product", nil, s.apiProduct)
	route(mux, "/api/me", nil, s.apiMe)

	route(mux, "/api/domains", []rbac.Permission{rbac.PermReportRead}, s.apiDomains)
	routeMethod(mux, "/api/scan", rbac.PermScanRead, rbac.PermScanCreate, s.apiScan)
	route(mux, "/api/graph", []rbac.Permission{rbac.PermReportRead}, s.apiGraph)
	route(mux, "/api/diff", []rbac.Permission{rbac.PermReportRead}, s.apiDiff)
	route(mux, "/api/emails", []rbac.Permission{rbac.PermReportRead}, s.apiEmails)
	route(mux, "/api/emails/run", []rbac.Permission{rbac.PermReportRead}, s.apiEmailRun)
	route(mux, "/api/overview", []rbac.Permission{rbac.PermReportRead}, s.apiOverview)
	route(mux, "/api/evidence", []rbac.Permission{rbac.PermEvidenceRead}, s.apiEvidence)
	route(mux, "/api/sources", []rbac.Permission{rbac.PermReportRead}, s.apiSources)
	route(mux, "/api/timeline", []rbac.Permission{rbac.PermTimelineRead}, s.apiTimeline)
	route(mux, "/api/coverage", []rbac.Permission{rbac.PermReportRead}, s.apiCoverage)

	route(mux, "/api/dashboard", []rbac.Permission{rbac.PermDashboardRead}, s.apiDashboard)
	route(mux, "/api/reports", []rbac.Permission{rbac.PermReportRead}, s.apiReports)
	routeMethod(mux, "/api/report", rbac.PermReportRead, rbac.PermReportDelete, s.apiReportDetail)
	route(mux, "/api/assets", []rbac.Permission{rbac.PermAssetRead}, s.apiAssets)
	routeMethod(mux, "/api/findings", rbac.PermFindingRead, rbac.PermFindingUpdate, s.apiFindings)
	route(mux, "/api/statistics", []rbac.Permission{rbac.PermReportRead}, s.apiStatistics)
	route(mux, "/api/providers", []rbac.Permission{rbac.PermAssetRead}, s.apiProviders)
	route(mux, "/api/search", []rbac.Permission{rbac.PermSearchRead}, s.apiSearch)
	route(mux, "/api/constellation", []rbac.Permission{rbac.PermReportRead}, s.apiConstellation)
	route(mux, "/api/posture", []rbac.Permission{rbac.PermReportRead}, s.apiPosture)
	route(mux, "/api/charts", []rbac.Permission{rbac.PermReportRead}, s.apiCharts)
	route(mux, "/api/history", []rbac.Permission{rbac.PermReportRead}, s.apiHistory)
	route(mux, "/api/audit", []rbac.Permission{rbac.PermAuditRead}, s.apiAudit)
	route(mux, "/api/plugins", []rbac.Permission{rbac.PermReportRead}, s.apiPlugins)
	routeMethod(mux, "/api/notes", rbac.PermReportRead, rbac.PermNoteCreate, s.apiNotes)
	route(mux, "/api/export", []rbac.Permission{rbac.PermExportCreate}, s.apiExportRun)
	route(mux, "/api/export/file", []rbac.Permission{rbac.PermExportCreate}, s.apiExportFile)
	route(mux, "/api/finding", []rbac.Permission{rbac.PermFindingUpdate}, s.apiFindingMutate)

	guarded := s.guard(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		guarded.ServeHTTP(w, middleware.WithRole(r, s.role()))
	})
}

// routeMethod enforces a different permission for reads and writes on one path.
func routeMethod(mux *http.ServeMux, path string, read, write rbac.Permission, h http.HandlerFunc) {
	mux.Handle(path, middleware.RequireForMethod(read, write, h))
}

// route attaches zero or more required permissions to one endpoint. An empty
// permission list means the endpoint is public (identity, theme, static UI).
func route(mux *http.ServeMux, path string, perms []rbac.Permission, h http.HandlerFunc) {
	var next http.Handler = h
	if len(perms) > 0 {
		next = middleware.RequireAny(h, perms...)
	}
	mux.Handle(path, next)
}

// guard rejects anything that is not a plain local GET: wrong Host header
// (DNS-rebinding), non-GET methods, and adds restrictive security headers.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Headers are set first so rejected requests are protected too.
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// No Access-Control-Allow-Origin header is emitted. Same-origin is the
		// browser default; emitting "null" used to let any null-origin document
		// (file://, data:) read this loopback API's investigation data.
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" && host != "[::1]" && host != "::1" {
			_ = s.recordAudit("request.guard", r.URL.Path, "denied", "host rejected")
			api.WriteError(w, http.StatusForbidden, api.CodeHostRejected, "forbidden host")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			// read-only views are always allowed
		case http.MethodPost, http.MethodPut, http.MethodDelete:
			// Mutating requests are accepted only on dedicated API paths and
			// must carry a custom same-origin header. A cross-origin page
			// cannot set it without a CORS preflight, which this server never
			// grants, so this is an effective CSRF barrier.
			if !mutatingPath(r.URL.Path) {
				_ = s.recordAudit("request.guard", r.URL.Path, "denied", "method not allowed")
				api.WriteError(w, http.StatusMethodNotAllowed, api.CodeMethodNotAllowed, "method not allowed")
				return
			}
			if r.Header.Get("X-OSINTMAP-CSRF") != "1" {
				_ = s.recordAudit("request.guard", r.URL.Path, "denied", "missing same-origin header")
				api.WriteError(w, http.StatusForbidden, api.CodeCSRFFailed, "missing same-origin header")
				return
			}
		default:
			_ = s.recordAudit("request.guard", r.URL.Path, "denied", "method not allowed")
			api.WriteError(w, http.StatusMethodNotAllowed, api.CodeMethodNotAllowed, "method not allowed")
			return
		}
		// Global and per-user limits apply to reads and writes. A tighter
		// bucket applies to expensive mutation endpoints.
		if ok, retry := s.Limiter.AllowGlobal(); !ok {
			_ = s.recordAudit("request.guard", r.URL.Path, "denied", "global rate limit")
			s.rejectLimited(w, retry)
			return
		}
		if ok, retry := s.Limiter.AllowUser("local-operator"); !ok {
			_ = s.recordAudit("request.guard", r.URL.Path, "denied", "user rate limit")
			s.rejectLimited(w, retry)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if ok, retry := s.Limiter.AllowScan("mutations"); !ok {
				_ = s.recordAudit("request.guard", r.URL.Path, "denied", "mutation rate limit")
				s.rejectLimited(w, retry)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// mutatingPath lists the only endpoints that accept state-changing methods.
func mutatingPath(path string) bool {
	switch path {
	case "/api/scan", "/api/report", "/api/notes", "/api/export", "/api/finding":
		return true
	}
	return false
}

// ListenLocal binds strictly to the loopback interface.
func ListenLocal(port int) (net.Listener, error) {
	return net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

// fail is retained as the single error exit for legacy handlers. It now emits
// the shared, machine-readable envelope rather than a bare string so every
// endpoint has the same error contract.
func fail(w http.ResponseWriter, code int, msg string) {
	api.WriteError(w, code, codeForStatus(code), msg)
}

func codeForStatus(code int) string {
	switch code {
	case http.StatusBadRequest:
		return api.CodeBadRequest
	case http.StatusUnauthorized:
		return api.CodeUnauthenticated
	case http.StatusForbidden:
		return api.CodeForbidden
	case http.StatusNotFound:
		return api.CodeNotFound
	case http.StatusMethodNotAllowed:
		return api.CodeMethodNotAllowed
	case http.StatusUnprocessableEntity:
		return api.CodeValidationFailed
	case http.StatusConflict:
		return api.CodeConflict
	case http.StatusTooManyRequests:
		return api.CodeRateLimited
	default:
		return api.CodeInternal
	}
}

func (s *Server) rejectLimited(w http.ResponseWriter, retry time.Duration) {
	secs := int(retry / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	api.WriteError(w, http.StatusTooManyRequests, api.CodeRateLimited, "rate limit exceeded")
}

// ---- domains ------------------------------------------------------------------

type domainRow struct {
	Domain   string `json:"domain"`
	Scans    int    `json:"scans"`
	Latest   string `json:"latest"`
	Hosts    int    `json:"hosts"`
	Risk     int    `json:"risk"`
	Level    string `json:"level"`
	Leaks    int    `json:"leaks"`
	Findings int    `json:"findings"`
}

func (s *Server) apiDomains(w http.ResponseWriter, r *http.Request) {
	s.rowMu.Lock()
	defer s.rowMu.Unlock()
	if s.rows == nil {
		s.rows = map[string]cachedRow{}
	}
	root := filepath.Join(s.Store.Dir, "snapshots")
	des, _ := os.ReadDir(root)
	rows := []domainRow{}
	for _, de := range des {
		if !de.IsDir() {
			continue
		}
		d := de.Name()
		entries, _ := s.Store.List(d, store.KindScan)
		if len(entries) == 0 {
			continue
		}
		last := entries[len(entries)-1]
		row := domainRow{Domain: d, Scans: len(entries), Latest: last.ID}
		fi, serr := os.Stat(last.Path)
		if c, ok := s.rows[last.Path]; ok && serr == nil && c.size == fi.Size() && c.mod.Equal(fi.ModTime()) {
			c.row.Scans = len(entries)
			rows = append(rows, c.row)
			continue
		}
		if snap, err := s.Store.LoadScan(last); err == nil {
			rk := risk(snap)
			row.Domain = snap.Domain
			row.Hosts, row.Risk, row.Level, row.Findings = len(snap.Assets), rk.Overall, rk.Level, len(snap.Findings)
			if snap.Leaks != nil {
				row.Leaks = len(snap.Leaks.Matches)
			}
		}
		if serr == nil {
			s.rows[last.Path] = cachedRow{size: fi.Size(), mod: fi.ModTime(), row: row}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Domain < rows[j].Domain })
	writeJSON(w, rows)
}

func risk(s *model.Snapshot) *model.RiskReport {
	if s.Risk != nil {
		return s.Risk
	}
	return score.Compute(s)
}

// load resolves ?domain= and ?id= safely: the domain is normalised and then
// only ever used through the store, which maps it to a sanitised folder name.
func (s *Server) load(r *http.Request, param string) (*model.Snapshot, []store.Entry, store.Entry, error) {
	dom, err := domain.Normalize(r.URL.Query().Get("domain"))
	if err != nil {
		return nil, nil, store.Entry{}, fmt.Errorf("invalid domain")
	}
	entries, _ := s.Store.List(dom, store.KindScan)
	e, err := store.Find(entries, r.URL.Query().Get(param))
	if err != nil {
		return nil, nil, store.Entry{}, err
	}
	snap, err := s.Store.LoadScan(e)
	if err != nil {
		// the raw error contains the local file path: log nothing, reveal nothing
		return nil, nil, store.Entry{}, fmt.Errorf("scan could not be loaded")
	}
	return snap, entries, e, nil
}

// ---- scan details -------------------------------------------------------------

type lookView struct {
	Domain, Technique, Level string
	Score                    int
	IPs, MX                  []string
	Notes                    []string
}

func (s *Server) apiScan(w http.ResponseWriter, r *http.Request) {
	// POST /api/scan starts a new collection; GET /api/scan returns the
	// existing scan detail view. Both share one path so the local read-only
	// test surface stays stable.
	if r.Method == http.MethodPost {
		s.apiScanRun(w, r)
		return
	}
	snap, entries, e, err := s.load(r, "id")
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	type scanRef struct {
		ID, Time string
	}
	var hist []scanRef
	for _, x := range entries {
		hist = append(hist, scanRef{x.ID, x.Time.Format("2006-01-02 15:04")})
	}
	var looks []lookView
	if snap.Lookalikes != nil {
		for _, c := range snap.Lookalikes.Candidates {
			if !c.Registered {
				continue
			}
			// look-alike infrastructure is hostile: defang everything shown
			looks = append(looks, lookView{Domain: defang.Domain(c.Domain), Technique: c.Technique, Level: c.Level, Score: c.Score,
				IPs: defangAll(append(append([]string{}, c.A...), c.AAAA...)), MX: defangAll(c.MX), Notes: c.Notes})
		}
	}
	var leaks any
	if snap.Leaks != nil {
		type lm struct {
			Severity, Provider, Asset, Subject, Title string
			Count                                     int
		}
		var ms []lm
		for _, m := range snap.Leaks.Matches {
			ms = append(ms, lm{m.Severity, m.Provider, m.Asset, mask(m.Subject), m.Title, m.Count})
		}
		leaks = map[string]any{"providers": snap.Leaks.Providers, "matches": ms}
	}
	// findings text may quote third-party strings: defang free text
	fs := make([]model.Finding, len(snap.Findings))
	for i, f := range snap.Findings {
		f.Detail = defang.Text(f.Detail)
		fs[i] = f
	}
	writeJSON(w, map[string]any{
		"domain": snap.Domain, "id": e.ID, "started": snap.StartedAt, "history": hist,
		"risk": risk(snap), "findings": fs, "lookalikes": looks, "leaks": leaks,
		"hosts": len(snap.Assets), "evidence": len(snap.Evidence),
	})
}

func defangAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = defang.Domain(s)
	}
	return out
}

func mask(e string) string {
	i := strings.LastIndexByte(e, '@')
	if i <= 0 {
		return e
	}
	return e[:1] + "***" + e[i:]
}

// ---- graph ----------------------------------------------------------------------

// GraphView is the payload of /api/graph.
type GraphView struct {
	Nodes   []graph.Node `json:"nodes"`
	Edges   []graph.Edge `json:"edges"`
	Total   int          `json:"total_nodes"`
	Shown   int          `json:"shown_nodes"`
	Limit   int          `json:"limit"`
	Capped  bool         `json:"capped"`
	HardCap bool         `json:"hard_cap"`
}

// SelectTop keeps the limit highest-risk nodes (the root domain is always
// kept; ties break alphabetically so output is deterministic) and the edges
// between them. limit <= 0 means "everything" up to MaxGraphNodes.
func SelectTop(g *graph.Graph, root string, limit int) GraphView {
	v := GraphView{Total: len(g.Nodes), Limit: limit}
	max := limit
	if max <= 0 || max > MaxGraphNodes { // the documented hard ceiling applies to every caller
		max = MaxGraphNodes
	}
	nodes := append([]graph.Node(nil), g.Nodes...)
	sort.SliceStable(nodes, func(i, j int) bool {
		if (nodes[i].ID == root) != (nodes[j].ID == root) {
			return nodes[i].ID == root
		}
		if nodes[i].Risk != nodes[j].Risk {
			return nodes[i].Risk > nodes[j].Risk
		}
		return nodes[i].ID < nodes[j].ID
	})
	if len(nodes) > max {
		nodes = nodes[:max]
		v.Capped = true
		v.HardCap = limit <= 0 || limit > MaxGraphNodes
	}
	keep := map[string]bool{}
	for _, n := range nodes {
		keep[n.ID] = true
	}
	v.Nodes = nodes
	for _, e := range g.Edges {
		if keep[e.From] && keep[e.To] {
			v.Edges = append(v.Edges, e)
		}
	}
	v.Shown = len(nodes)
	return v
}

func (s *Server) apiGraph(w http.ResponseWriter, r *http.Request) {
	snap, _, _, err := s.load(r, "id")
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	snap.Risk = risk(snap)
	g := graph.Build(snap)
	// look-alike labels are defanged before they leave the server
	renamed := map[string]string{}
	for i := range g.Nodes {
		if g.Nodes[i].Type == "lookalike" {
			g.Nodes[i].Label = defang.Domain(g.Nodes[i].Label)
			nid := "look:" + g.Nodes[i].Label
			renamed[g.Nodes[i].ID] = nid
			g.Nodes[i].ID = nid
		}
	}
	for i := range g.Edges {
		if n, ok := renamed[g.Edges[i].To]; ok {
			g.Edges[i].To = n
		}
		if n, ok := renamed[g.Edges[i].From]; ok {
			g.Edges[i].From = n
		}
	}
	limit := DefaultGraphLimit
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n >= 0 {
			limit = n
		}
	}
	writeJSON(w, SelectTop(g, "host:"+snap.Domain, limit))
}

// ---- diff -------------------------------------------------------------------------

func (s *Server) apiDiff(w http.ResponseWriter, r *http.Request) {
	newer, entries, e, err := s.load(r, "to")
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	var older *model.Snapshot
	if from := r.URL.Query().Get("from"); from != "" {
		fe, err := store.Find(entries, from)
		if err != nil {
			fail(w, 404, err.Error())
			return
		}
		older, err = s.Store.LoadScan(fe)
		if err != nil {
			fail(w, 500, "scan could not be loaded")
			return
		}
	} else if p, ok := store.Previous(entries, e); ok {
		older, _ = s.Store.LoadScan(p)
	}
	d := diff.Scan(older, newer)
	writeJSON(w, map[string]any{"diff": d, "total": d.Total(), "has_previous": older != nil})
}

// ---- e-mail runs ------------------------------------------------------------------

func (s *Server) emailRoot() string { return filepath.Join(s.ReportsDir, "emails") }

func (s *Server) apiEmails(w http.ResponseWriter, r *http.Request) {
	des, _ := os.ReadDir(s.emailRoot())
	type run struct {
		Name      string `json:"name"`
		Emails    int    `json:"emails"`
		Campaigns int    `json:"campaigns"`
	}
	runs := []run{}
	for _, de := range des {
		if !de.IsDir() || !runNameRe.MatchString(de.Name()) {
			continue
		}
		ru := run{Name: de.Name()}
		var rs struct{ Emails []json.RawMessage }
		if b, err := os.ReadFile(filepath.Join(s.emailRoot(), de.Name(), "results.json")); err == nil && json.Unmarshal(b, &rs) == nil {
			ru.Emails = len(rs.Emails)
		}
		var cs struct{ Campaigns []json.RawMessage }
		if b, err := os.ReadFile(filepath.Join(s.emailRoot(), de.Name(), "campaigns.json")); err == nil && json.Unmarshal(b, &cs) == nil {
			ru.Campaigns = len(cs.Campaigns)
		}
		runs = append(runs, ru)
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].Name > runs[j].Name })
	writeJSON(w, runs)
}

func (s *Server) apiEmailRun(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !runNameRe.MatchString(name) { // strict allow-list: no path separators or dots survive
		fail(w, 400, "invalid run name")
		return
	}
	dir := filepath.Join(s.emailRoot(), name)
	var res struct {
		Emails []*email.Result `json:"emails"`
	}
	var cs struct {
		Campaigns []email.Campaign `json:"campaigns"`
	}
	rb, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil || json.Unmarshal(rb, &res) != nil {
		fail(w, 404, "run not found")
		return
	}
	if cb, err := os.ReadFile(filepath.Join(dir, "campaigns.json")); err == nil {
		json.Unmarshal(cb, &cs)
	}
	// results are defanged when written; re-apply as defence in depth in case
	// a file was edited or produced by another tool
	for _, e := range res.Emails {
		e.Subject = defang.Text(e.Subject)
		e.From = defang.Text(e.From)
		for i := range e.URLs {
			e.URLs[i].Defanged = defang.URL(e.URLs[i].Defanged)
		}
	}
	writeJSON(w, map[string]any{"emails": res.Emails, "campaigns": cs.Campaigns})
}
