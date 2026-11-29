package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"osintmap/internal/graph"
	"osintmap/internal/model"
	"osintmap/internal/store"
)

func fixture(t *testing.T, hosts int) *Server {
	dir := t.TempDir()
	st := store.Store{Dir: filepath.Join(dir, "data")}
	snap := &model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com", StartedAt: time.Now(), Apex: model.Apex{NS: []string{"ns1.x.net"}}}
	snap.Assets = append(snap.Assets, model.Asset{Name: "example.com", Type: "apex", Alive: true, DNS: model.DNSRecords{A: []string{"203.0.113.1"}}})
	for i := 0; i < hosts; i++ {
		snap.Assets = append(snap.Assets, model.Asset{Name: fmt.Sprintf("h%d.example.com", i), Alive: true, DNS: model.DNSRecords{A: []string{fmt.Sprintf("203.0.%d.%d", i/250, i%250+1)}}})
		if i%10 == 0 {
			snap.Findings = append(snap.Findings, model.Finding{Severity: "high", Category: "takeover", Asset: fmt.Sprintf("h%d.example.com", i), Title: "Possible subdomain takeover (x)"})
		}
	}
	snap.Lookalikes = &model.LookalikeScan{Candidates: []model.LookalikeCandidate{{Domain: "exmple.com", Registered: true, Level: "high", Score: 80, A: []string{"198.51.100.4"}, MX: []string{"mx.evil.test."}}}}
	snap.Leaks = &model.LeakReport{Matches: []model.LeakMatch{{Provider: "x", Subject: "alice@example.com", Asset: "example.com", Title: "t", Severity: "high"}}}
	if _, err := st.SaveScan(snap); err != nil {
		t.Fatal(err)
	}
	// e-mail run
	run := filepath.Join(dir, "reports", "emails", "2026-11-13_1200")
	os.MkdirAll(run, 0o755)
	os.WriteFile(filepath.Join(run, "results.json"), []byte(`{"emails":[{"id":"abc","subject":"visit https://evil.test/x","from":"a[@]b[.]test","score":80,"verdict":"High-Risk Phishing","urls":[{"defanged":"http://evil.test/a"}]}]}`), 0o644)
	os.WriteFile(filepath.Join(run, "campaigns.json"), []byte(`{"campaigns":[]}`), 0o644)
	return &Server{Store: st, ReportsDir: filepath.Join(dir, "reports")}
}

func get(h http.Handler, path, host string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestGraphCapAndRoot(t *testing.T) {
	s := fixture(t, 600)
	w := get(s.Handler(), "/api/graph?domain=example.com", "127.0.0.1:8787")
	var g GraphView
	if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil || w.Code != 200 {
		t.Fatalf("%d %v %s", w.Code, err, w.Body.String()[:80])
	}
	if g.Shown != 200 || !g.Capped || g.Total < 600 {
		t.Fatalf("cap not applied: %+v", g.Shown)
	}
	root := false
	for _, n := range g.Nodes {
		if n.ID == "host:example.com" {
			root = true
		}
	}
	if !root {
		t.Fatal("root domain dropped")
	}
	// the highest-risk nodes win
	hi := 0
	for _, n := range g.Nodes {
		if n.Risk >= 30 {
			hi++
		}
	}
	if hi < 60 {
		t.Fatalf("risky nodes not prioritised: %d", hi)
	}
	for _, e := range g.Edges {
		found := 0
		for _, n := range g.Nodes {
			if n.ID == e.From || n.ID == e.To {
				found++
			}
		}
		if found < 2 {
			t.Fatal("dangling edge")
		}
	}
	// expand
	w = get(s.Handler(), "/api/graph?domain=example.com&limit=0", "localhost:8787")
	var g2 GraphView
	json.Unmarshal(w.Body.Bytes(), &g2)
	if g2.Shown <= 200 || g2.Shown > MaxGraphNodes {
		t.Fatalf("expand: %d", g2.Shown)
	}
	// look-alike labels are defanged
	if strings.Contains(w.Body.String(), `"exmple.com"`) {
		t.Fatal("raw look-alike in graph")
	}
}

func TestSelectTopDeterministic(t *testing.T) {
	g := &graph.Graph{}
	for i := 0; i < 50; i++ {
		g.Nodes = append(g.Nodes, graph.Node{ID: fmt.Sprintf("n%02d", i), Risk: i % 5})
	}
	a, b := SelectTop(g, "n00", 10), SelectTop(g, "n00", 10)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) || a.Nodes[0].ID != "n00" {
		t.Fatal("non deterministic or root not first")
	}
}

func TestGuardHostAndMethod(t *testing.T) {
	s := fixture(t, 3)
	h := s.Handler()
	if w := get(h, "/api/domains", "evil.example.com"); w.Code != 403 {
		t.Fatalf("DNS-rebinding host accepted: %d", w.Code)
	}
	for _, host := range []string{"127.0.0.1:8787", "localhost:8787", "[::1]:8787"} {
		if w := get(h, "/api/domains", host); w.Code != 200 {
			t.Fatalf("%s: %d", host, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/api/domains", nil)
	r.Host = "127.0.0.1:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 405 {
		t.Fatal("POST accepted")
	}
	w = get(h, "/", "127.0.0.1:1")
	for _, k := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"} {
		if w.Header().Get(k) == "" {
			t.Fatalf("missing %s", k)
		}
	}
}

func TestPathTraversalRejected(t *testing.T) {
	s := fixture(t, 3)
	h := s.Handler()
	for _, p := range []string{
		"/api/emails/run?name=../../data/snapshots", "/api/emails/run?name=..%2f..%2fetc", "/api/emails/run?name=2026-11-13_1200/../..",
		"/api/emails/run?name=C:%5Cwindows", "/api/scan?domain=../../etc/passwd", "/api/scan?domain=..", "/api/graph?domain=%2e%2e%2f",
	} {
		w := get(h, p, "127.0.0.1:1")
		if w.Code == 200 {
			t.Errorf("%s accepted: %s", p, w.Body.String())
		}
	}
	if w := get(h, "/api/emails/run?name=2026-11-13_1200", "127.0.0.1:1"); w.Code != 200 {
		t.Fatalf("valid run rejected: %d", w.Code)
	}
}

func TestResponsesAreDefangedAndMasked(t *testing.T) {
	s := fixture(t, 3)
	h := s.Handler()
	var all string
	for _, p := range []string{"/api/scan?domain=example.com", "/api/emails/run?name=2026-11-13_1200", "/api/graph?domain=example.com"} {
		w := get(h, p, "127.0.0.1:1")
		if w.Code != 200 {
			t.Fatalf("%s %d", p, w.Code)
		}
		all += w.Body.String()
	}
	for _, bad := range []string{"http://", "https://", "198.51.100.4", "exmple.com", "evil.test", "alice@example.com"} {
		if strings.Contains(all, bad) {
			t.Errorf("raw %q in API output", bad)
		}
	}
	if !strings.Contains(all, "hxxp[:]//evil[.]test") {
		t.Error("expected defanged URL")
	}
}

func TestEmbeddedAssetsAreSelfContained(t *testing.T) {
	re := regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']?https?://|url\(\s*["']?https?://|@import\s+["']?https?://|\bimport\s*\(\s*["']https?://`)
	fs.WalkDir(staticFS, "static", func(p string, d fs.DirEntry, err error) error {
		if d.IsDir() {
			return nil
		}
		b, _ := staticFS.ReadFile(p)
		if re.Match(b) {
			t.Errorf("%s references an external resource", p)
		}
		if strings.HasSuffix(p, ".js") && strings.Contains(string(b), "innerHTML") && !strings.Contains(string(b), "never innerHTML") {
			t.Errorf("%s uses innerHTML", p)
		}
		return nil
	})
	if _, err := staticFS.ReadFile("static/index.html"); err != nil {
		t.Fatal(err)
	}
}

func TestListenLocalOnly(t *testing.T) {
	ln, err := ListenLocal(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !strings.HasPrefix(ln.Addr().String(), "127.0.0.1:") {
		t.Fatalf("bound to %s", ln.Addr())
	}
}

func TestDomainsAndDiffEndpoints(t *testing.T) {
	s := fixture(t, 3)
	h := s.Handler()
	var rows []domainRow
	json.Unmarshal(get(h, "/api/domains", "127.0.0.1:1").Body.Bytes(), &rows)
	if len(rows) != 1 || rows[0].Domain != "example.com" || rows[0].Leaks != 1 {
		t.Fatalf("%+v", rows)
	}
	if w := get(h, "/api/diff?domain=example.com", "127.0.0.1:1"); w.Code != 200 || !strings.Contains(w.Body.String(), `"has_previous":false`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestSelectTopHardCapAppliesToLargeLimit(t *testing.T) {
	g := &graph.Graph{}
	for i := 0; i < MaxGraphNodes+500; i++ {
		g.Nodes = append(g.Nodes, graph.Node{ID: fmt.Sprintf("n%05d", i)})
	}
	v := SelectTop(g, "root", 100000)
	if v.Shown != MaxGraphNodes || !v.Capped || !v.HardCap {
		t.Fatalf("shown=%d capped=%v hard=%v", v.Shown, v.Capped, v.HardCap)
	}
}

func TestDomainsCacheInvalidatesOnNewScan(t *testing.T) {
	st := store.Store{Dir: t.TempDir()}
	snap := &model.Snapshot{Domain: "example.com", StartedAt: time.Now(), Assets: []model.Asset{{Name: "example.com", Type: "apex"}}}
	if _, err := st.SaveScan(snap); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&Server{Store: st, ReportsDir: t.TempDir()}).Handler())
	defer srv.Close()
	hosts := func() int {
		r, err := http.Get(srv.URL + "/api/domains")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var rows []domainRow
		json.NewDecoder(r.Body).Decode(&rows)
		return rows[0].Hosts
	}
	if h := hosts(); h != 1 {
		t.Fatalf("hosts=%d", h)
	}
	snap2 := *snap
	snap2.StartedAt = snap.StartedAt.Add(2 * time.Second)
	snap2.Assets = append(append([]model.Asset{}, snap.Assets...), model.Asset{Name: "a.example.com"}, model.Asset{Name: "b.example.com"})
	if _, err := st.SaveScan(&snap2); err != nil {
		t.Fatal(err)
	}
	if h := hosts(); h != 3 {
		t.Fatalf("stale cached row: hosts=%d", h)
	}
}

// The UI is served with `style-src 'self'`: any inline style attribute in the
// shell is silently dropped by the browser (this once hid the legend colours),
// and no script may build markup from strings.
func TestStaticAssetsRespectCSP(t *testing.T) {
	idx, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(idx, []byte(" style=")) || bytes.Contains(idx, []byte("<style")) || bytes.Contains(idx, []byte(" onclick=")) {
		t.Fatal("index.html contains inline style or handlers, which the Content-Security-Policy blocks")
	}
	for _, f := range []string{"static/app.js", "static/graph.js"} {
		raw, _ := staticFS.ReadFile(f)
		var code []byte
		for _, ln := range bytes.Split(raw, []byte("\n")) { // comments may mention the banned names
			if !bytes.HasPrefix(bytes.TrimSpace(ln), []byte("//")) {
				code = append(append(code, ln...), '\n')
			}
		}
		js := code
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
			if bytes.Contains(js, []byte(bad)) {
				t.Fatalf("%s uses %s", f, bad)
			}
		}
	}
}

func TestNewIntelligenceEndpoints(t *testing.T) {
	s := &Server{Store: store.Store{Dir: t.TempDir()}}
	// seed one scan
	snap := &model.Snapshot{Version: model.SnapshotVersion, Tool: "osintmap test", Domain: "example.com",
		StartedAt:  time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 11, 18, 12, 1, 0, 0, time.UTC),
		Sources:    []model.SourceResult{{Name: "crtsh", Count: 2}},
		Assets:     []model.Asset{{Name: "example.com", DNS: model.DNSRecords{Status: "ok", A: []string{"1.2.3.4"}}}},
		Findings:   []model.Finding{{ID: "F1", Severity: "high", Confidence: "medium", Asset: "example.com", Title: "test finding"}},
		Evidence: []model.Evidence{{ID: "E0001", Kind: "dns", Source: "resolver", Target: "example.com A",
			FetchedAt: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), Status: "ok", SHA256: "abc"}},
	}
	if _, err := s.Store.SaveScan(snap); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/overview?domain=example.com", "/api/evidence?domain=example.com",
		"/api/sources?domain=example.com", "/api/timeline?domain=example.com", "/api/coverage?domain=example.com"} {
		w := get(s.Handler(), path, "127.0.0.1:8787")
		if w.Code != http.StatusOK {
			t.Fatalf("%s -> %d: %s", path, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "{") {
			t.Fatalf("%s returned no JSON", path)
		}
	}
}

func TestThemeCSSAndStaticRedesign(t *testing.T) {
	s := &Server{Store: store.Store{Dir: t.TempDir()}}
	w := get(s.Handler(), "/theme.css?name=arctic", "127.0.0.1:8787")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "--accent") {
		t.Fatalf("theme.css -> %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "#155e75") {
		t.Fatal("arctic palette not served")
	}
	w = get(s.Handler(), "/theme.css?name=invalid", "127.0.0.1:8787")
	if !strings.Contains(w.Body.String(), "#4d9fff") {
		t.Fatal("unknown theme must fall back to midnight")
	}

	index, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	// The flagship workspace uses an original rail layout and the signature
	// constellation. These markers guard the redesigned identity.
	for _, want := range []string{"class=\"rail\"", "id=\"view\"", "id=\"theme\"", "theme.css", "gate-title"} {
		if !strings.Contains(string(index), want) {
			t.Fatalf("index missing %q", want)
		}
	}
	css, _ := staticFS.ReadFile("static/style.css")
	if !strings.Contains(string(css), "var(--bg") || !strings.Contains(string(css), "@media (max-width: 1100px)") {
		t.Fatal("style.css lacks tokens or responsive rules")
	}
	app, _ := staticFS.ReadFile("static/app.js")
	if strings.Contains(string(app), "innerHTML") {
		t.Fatal("app.js uses unsafe DOM insertion")
	}
	if !strings.Contains(string(app), "constellation-canvas") {
		t.Fatal("app.js does not mount the signature constellation")
	}
	constellation, _ := staticFS.ReadFile("static/constellation.js")
	if !strings.Contains(string(constellation), "--danger") {
		t.Fatal("constellation.js is not theme-aware")
	}
	if _, err := staticFS.ReadFile("static/charts.js"); err != nil {
		t.Fatal("custom chart system missing")
	}
}

func TestOverviewEndpointDefangs(t *testing.T) {
	s := &Server{Store: store.Store{Dir: t.TempDir()}}
	snap := &model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com",
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(),
		Findings: []model.Finding{{ID: "F1", Severity: "high", Asset: "evil.example.com", Title: "http://evil.test/x"}},
		Evidence: []model.Evidence{{ID: "E1", Source: "web", Target: "http://evil.test/x", FetchedAt: time.Now(), SHA256: "x"}},
	}
	if _, err := s.Store.SaveScan(snap); err != nil {
		t.Fatal(err)
	}
	w := get(s.Handler(), "/api/overview?domain=example.com", "127.0.0.1:8787")
	body := w.Body.String()
	if strings.Contains(body, "http://evil.test") || strings.Contains(body, "evil.example.com") {
		t.Fatalf("overview not defanged: %s", body)
	}
}
