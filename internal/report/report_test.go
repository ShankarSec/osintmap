package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

func sample() *Data {
	now := time.Date(2026, 11, 2, 15, 30, 0, 0, time.UTC)
	exp := now.Add(48 * time.Hour)
	snap := &model.Snapshot{
		Domain: "example.com", Tool: "t", StartedAt: now, FinishedAt: now,
		Options: map[string]string{"probe": "true"},
		Apex:    model.Apex{NS: []string{"ns1.x.net"}, MX: []string{"10 mx.example.com"}, RDAP: &model.RDAP{Registrar: "Reg", Expires: &exp}},
		Assets: []model.Asset{
			{Name: "example.com", Type: "apex", Alive: true, DNS: model.DNSRecords{A: []string{"1.2.3.4"}}},
			{Name: "evil.example.com", Alive: true, DNS: model.DNSRecords{A: []string{"1.2.3.5"}},
				Web: &model.WebInfo{URL: "https://evil.example.com/", Status: 200, Title: `=HYPERLINK("http://x")<script>alert(1)</script>`, Tech: []string{"nginx"}}},
		},
		Findings: []model.Finding{{ID: "F001", Severity: "high", Category: "x", Asset: "example.com", Title: "Bad thing", Detail: "d", Recommendation: "r"}},
		Evidence: []model.Evidence{{ID: "E0001", Kind: "http", Source: "crtsh", Target: "https://crt.sh/?q=x", Status: "200", Bytes: 5, SHA256: strings.Repeat("ab", 32), FetchedAt: now}},
		Sources:  []model.SourceResult{{Name: "crtsh", Count: 2}, {Name: "otx", Error: "boom"}},
	}
	look := &model.LookalikeScan{Domain: "example.com", Generated: 10, Checked: 10, Registered: 1,
		Candidates: []model.LookalikeCandidate{
			{Domain: "exmple.com", Technique: "omission", Registered: true, Level: "medium", Score: 60, MX: []string{"10 mx"}, A: []string{"6.6.6.6"}},
			{Domain: "nope.com", Technique: "omission", Registered: false, Level: "none"},
		}}
	snap.Lookalikes = look
	return &Data{
		Tool: "t", Domain: "example.com", Kind: "scan", Generated: now, Snapshot: snap, Lookalike: look,
		PrevID: "20261101T000000Z",
		Diff: &model.Diff{Domain: "example.com", From: now.Add(-24 * time.Hour), NewHosts: []string{"evil.example.com"},
			ApexChanges: []model.Change{{Asset: "example.com", Field: "mail servers (MX)", Added: []string{"10 mx"}}}},
		LookalikeDiff: &model.LookalikeDiff{From: now.Add(-24 * time.Hour), Changes: []model.LookalikeChange{{Domain: "exmple.com", Kind: "mx-added", Detail: "started accepting mail"}}},
	}
}

func TestWriteAndVerify(t *testing.T) {
	root := t.TempDir()
	d := sample()
	dir, err := NewFolder(root, "example.com", d.Generated, "")
	if err != nil {
		t.Fatal(err)
	}
	dir2, _ := NewFolder(root, "example.com", d.Generated, "")
	if dir2 == dir || !strings.HasSuffix(dir2, "-2") {
		t.Fatalf("folder collision handling: %s %s", dir, dir2)
	}
	if filepath.Base(dir) != "2026-11-02_1530" {
		t.Fatalf("folder name %s", filepath.Base(dir))
	}
	files, err := Write(dir, d, []string{"txt", "html"}, map[string][]byte{"E0001": []byte("raw")})
	if err != nil || len(files) != 2 {
		t.Fatalf("write: %v %v", err, files)
	}
	for _, f := range []string{"report.txt", "report.html", "assets.csv", "findings.csv", "lookalikes.csv", "graph.json", "graph.dot",
		"evidence.json", "snapshot.json", "diff.json", "lookalike-diff.json", "raw/E0001.bin", evidence.SumsFile} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(f))); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	res, err := evidence.Verify(dir)
	if err != nil || !res.Clean() {
		t.Fatalf("verify: %v %+v", err, res)
	}
	// tamper
	os.WriteFile(filepath.Join(dir, "report.txt"), []byte("edited"), 0o644)
	if res, _ := evidence.Verify(dir); res.Clean() || len(res.Modified) != 1 {
		t.Fatal("tamper not detected")
	}
}

func TestHTMLEscapesAndContent(t *testing.T) {
	dir := t.TempDir()
	if _, err := Write(dir, sample(), []string{"html"}, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	h := string(b)
	if strings.Contains(h, "<script>alert(1)</script>") {
		t.Fatal("page title was not escaped (XSS)")
	}
	for _, want := range []string{"Bad thing", "evil.example.com", "exmple[.]com", "mail servers (MX)", "Changes since previous scan", "boom", "E0001", "10 mx"} {
		if !strings.Contains(h, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(h, "nope.com") {
		t.Error("unregistered look-alikes must be hidden by default")
	}
	if strings.Contains(h, "http://") && strings.Contains(h, "<script src") {
		t.Error("report must not load external scripts")
	}
}

func TestTXTContent(t *testing.T) {
	dir := t.TempDir()
	if _, err := Write(dir, sample(), []string{"txt"}, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "report.txt"))
	s := string(b)
	for _, want := range []string{"OSINTMAP REPORT: example.com", "SUMMARY", "NEW HOST  evil.example.com", "[HIGH] F001", "ASSET DETAILS", "LOOK-ALIKE DOMAINS", "EVIDENCE (1 records)", "osintmap verify"} {
		if !strings.Contains(s, want) {
			t.Errorf("txt missing %q", want)
		}
	}
}

func TestCSVInjection(t *testing.T) {
	dir := t.TempDir()
	Write(dir, sample(), []string{"txt"}, nil)
	b, _ := os.ReadFile(filepath.Join(dir, "assets.csv"))
	if !strings.Contains(string(b), `'=HYPERLINK`) {
		t.Fatalf("formula not neutralised:\n%s", b)
	}
}

func TestParseFormats(t *testing.T) {
	f, u, err := ParseFormats("all")
	if err != nil || len(f) != 3 || len(u) != 0 {
		t.Fatal(f, u, err)
	}
	f, u, err = ParseFormats("txt,pdf")
	if err != nil || len(f) != 2 || len(u) != 0 {
		t.Fatal(f, u, err)
	}
	if _, _, err := ParseFormats("docx"); err == nil {
		t.Fatal("unknown format must fail")
	}
}

func TestDiffOnlyAndLookalikeOnly(t *testing.T) {
	d := sample()
	d.Snapshot, d.Kind = nil, "lookalike"
	dir := t.TempDir()
	if _, err := Write(dir, d, []string{"txt", "html"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "lookalike-report.html")); err != nil {
		t.Fatal("lookalike report missing")
	}
	d2 := &Data{Tool: "t", Domain: "example.com", Kind: "diff", Generated: time.Now(), Diff: sample().Diff}
	dir2 := t.TempDir()
	if _, err := Write(dir2, d2, []string{"txt", "html"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir2, "diff-report.txt")); err != nil {
		t.Fatal("diff report missing")
	}
}

func TestPDFAndDefangedLookalikes(t *testing.T) {
	d := sample()
	dir := t.TempDir()
	if _, err := Write(dir, d, []string{"txt", "html", "pdf"}, nil); err != nil {
		t.Fatal(err)
	}
	pdfb, err := os.ReadFile(filepath.Join(dir, "report.pdf"))
	if err != nil || !strings.HasPrefix(string(pdfb), "%PDF-1.4") {
		t.Fatalf("pdf: %v", err)
	}
	for _, f := range []string{"report.txt", "report.html", "lookalikes.csv"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		if strings.Contains(string(b), "exmple.com") {
			t.Errorf("%s: raw look-alike domain", f)
		}
	}
	if r, err := evidence.Verify(dir); err != nil || !r.Clean() {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestRiskAndLeaksInReports(t *testing.T) {
	d := sample()
	d.Snapshot.Leaks = &model.LeakReport{CheckedAt: d.Generated,
		Providers: []model.LeakProviderResult{{Name: "hudsonrock", Status: "ok", Matches: 1}, {Name: "hibp", Status: "skipped", Error: "not configured"}},
		Matches: []model.LeakMatch{{Provider: "proxynova", Kind: "credential-exposure", Subject: "alice@example.com", Asset: "example.com",
			Title: "E-mail address appears in a public combo list (COMB)", Severity: "high", Evidence: []string{"E0002"}}}}
	dir := t.TempDir()
	if _, err := Write(dir, d, []string{"txt", "html", "pdf"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"report.txt", "report.html"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		s := string(b)
		if !strings.Contains(s, "a***@example.com") || strings.Contains(s, "alice@example.com") {
			t.Errorf("%s: leak subject not masked", f)
		}
		if !strings.Contains(s, "RISK") && !strings.Contains(s, "Risk score") {
			t.Errorf("%s: no risk section", f)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "snapshot.json"))
	if !strings.Contains(string(b), `"risk"`) {
		t.Error("risk not stored in snapshot.json")
	}
}

func TestTXTAndCSVStripTerminalControls(t *testing.T) {
	d := sample()
	d.Snapshot.Assets[0].Web = &model.WebInfo{Title: "x\x1b]0;pwned\x07\x1b[2J\u202eevil", Server: "srv"}
	d.Snapshot.Findings = append(d.Snapshot.Findings, model.Finding{ID: "F999", Severity: "low", Category: "x", Asset: "a",
		Title: "t\x1b[31mred", Detail: "d\rOVERWRITE", Recommendation: "=cmd|' /C calc'!A0"})
	dir := t.TempDir()
	if _, err := Write(dir, d, []string{"txt"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"report.txt", "findings.csv", "assets.csv"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		for _, r := range string(b) {
			if r == 0x1b || r == 7 || r == '\r' && f == "report.txt" || r == 0x202e {
				t.Fatalf("%s contains control rune %q", f, r)
			}
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "findings.csv"))
	if !strings.Contains(string(b), "'=cmd") {
		t.Fatal("formula not neutralised")
	}
}

func TestCSVSafeLeadingWhitespaceAndControls(t *testing.T) {
	cases := []struct{ in, want string }{
		{"=cmd|1", "'=cmd|1"},
		{"  =cmd|1", "'  =cmd|1"},
		{"\t@SUM(A1)", "'\t@SUM(A1)"},
		{"\n-hack", "'\n-hack"},
		{"normal value", "normal value"},
		{"", ""},
	}
	for _, c := range cases {
		if got := CSVSafe(c.in); got != c.want {
			t.Errorf("CSVSafe(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
