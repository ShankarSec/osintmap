package report

import (
	"bytes"
	"compress/zlib"
	"io"
	"osintmap/internal/model"
	"strings"
	"testing"
)

// BUG-076: exported reports must not print the absolute local path.
func TestReportsDoNotDiscloseLocalPath(t *testing.T) {
	d := sample()
	d.Folder = "/home/secretuser/cases/reports/example.com/2026-11-02_1530"
	var tb bytes.Buffer
	if err := RenderTXT(&tb, d); err != nil {
		t.Fatal(err)
	}
	var hb bytes.Buffer
	if err := RenderHTML(&hb, d); err != nil {
		t.Fatal(err)
	}
	out := tb.String() + pdfText(RenderPDF(d)) + hb.String()
	if strings.Contains(out, "secretuser") || strings.Contains(out, "/home/") {
		t.Fatal("absolute path leaked into report")
	}
	if !strings.Contains(tb.String(), "2026-11-02_1530") {
		t.Fatal("relative folder name should remain for verification")
	}
}

func TestCorrelationsRenderInAllFormatsAndDefangLookalikes(t *testing.T) {
	d := sample()
	d.Snapshot.Correlations = []model.Correlation{{
		ID: "C001", Rule: "lookalike-can-send-mail", Severity: "high", Confidence: "medium",
		Title: "1 look-alike domain(s) are set up to handle e-mail", Narrative: "narrative text",
		Basis: []string{"lookalike:exmple.com"}, Caveats: []string{"a caveat"},
		Frameworks: []model.FrameworkRef{{Framework: "MITRE ATT&CK", ID: "T1566", Name: "Phishing"}},
	}}
	var tb, hb bytes.Buffer
	if err := RenderTXT(&tb, d); err != nil {
		t.Fatal(err)
	}
	if err := RenderHTML(&hb, d); err != nil {
		t.Fatal(err)
	}
	pdfb := pdfText(RenderPDF(d))
	for name, out := range map[string]string{"txt": tb.String(), "html": hb.String()} {
		if !strings.Contains(out, "C001") || !strings.Contains(out, "narrative text") {
			t.Errorf("%s: correlation missing", name)
		}
		if strings.Contains(out, "exmple.com") && !strings.Contains(out, "exmple[.]com") {
			t.Errorf("%s: look-alike not defanged", name)
		}
	}
	if !strings.Contains(pdfb, "C001") {
		t.Error("pdf: correlation missing")
	}
	if !strings.Contains(tb.String(), "not a compliance") {
		t.Error("framework disclaimer missing")
	}
}

// pdfText inflates every FlateDecode stream so tests can search the visible text
// (a plain string search of the raw PDF would never see compressed content).
func pdfText(b []byte) string {
	var out strings.Builder
	out.Write(b)
	rest := b
	for {
		i := bytes.Index(rest, []byte("stream\n"))
		if i < 0 {
			break
		}
		rest = rest[i+7:]
		j := bytes.Index(rest, []byte("\nendstream"))
		if j < 0 {
			break
		}
		if zr, err := zlib.NewReader(bytes.NewReader(rest[:j])); err == nil {
			data, _ := io.ReadAll(zr)
			out.Write(data)
		}
		// Advance past the whole end marker; searching from j would rediscover
		// the "stream\n" suffix inside "endstream\n" on the next iteration.
		rest = rest[j+len("\nendstream"):]
	}
	return out.String()
}

func TestConfidenceShownInTXTAndHTML(t *testing.T) {
	d := sample()
	d.Snapshot.Findings = []model.Finding{{ID: "F001", Severity: "high", Confidence: "low", Category: "takeover", Asset: "a.example.com", Title: "Possible subdomain takeover, unconfirmed (X)"}}
	var tb, hb bytes.Buffer
	if err := RenderTXT(&tb, d); err != nil {
		t.Fatal(err)
	}
	if err := RenderHTML(&hb, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tb.String(), "Confidence: LOW") || !strings.Contains(hb.String(), `badge conf">low`) {
		t.Fatal("confidence not rendered")
	}
}

func TestFrameworkMappingSectionWithoutCorrelations(t *testing.T) {
	d := sample()
	d.Snapshot.Correlations = nil
	d.Snapshot.Findings = []model.Finding{{ID: "F001", Severity: "high", Category: "leaks", Asset: "example.com", Title: "t"}}
	var tb, hb bytes.Buffer
	if err := RenderTXT(&tb, d); err != nil {
		t.Fatal(err)
	}
	if err := RenderHTML(&hb, d); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"FRAMEWORK MAPPING", "FINDINGS MAPPED", "T1078", "not a compliance"} {
		if !strings.Contains(tb.String(), want) {
			t.Errorf("txt missing %q", want)
		}
	}
	if !strings.Contains(hb.String(), "<details>") || !strings.Contains(hb.String(), "T1078") {
		t.Error("html framework section missing")
	}
}
