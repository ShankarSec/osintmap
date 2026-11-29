package reporting

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"osintmap/internal/scoring"
	"osintmap/internal/story"
)

func sample() Input {
	e := scoring.NewEngine(scoring.EngineConfig{Name: "test", MaxScore: 100})
	e.Add(scoring.RiskFactor{Code: "AUTH-SPF-FAIL", Category: "Authentication", Points: 15, Severity: scoring.SeverityMedium, Confidence: scoring.ConfidenceHigh, Explanation: "SPF failed"})
	a := e.Assessment()
	a.Severity = scoring.SeverityHigh
	return Input{
		Title: "Phishing investigation", CaseID: "CASE-9",
		Generated: time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC),
		Findings: []story.Finding{{
			Group: "authentication", RuleID: "EMAIL-AUTH-003", Text: "SPF failed: visit https://evil.test/x",
			Severity: "medium", Confidence: "high", Explanation: "not authorised",
			Evidence: []string{"evil[.]test"}, Source: "header:Authentication-Results",
		}},
		Assessment:      &a,
		Story:           story.Output{ExecutiveSummary: "The sender claimed to represent Microsoft. SPF validation failed.", InvestigationNarrative: "The message presented itself as Microsoft.", RiskAssessment: "Risk assessment: score 15."},
		Evidence:        []string{"sha256:abc", "198[.]51[.]100[.]9"},
		IOCs:            []string{"evil[.]test", "hxxps[:]//evil[.]test/x"},
		MITRE:           []string{"MITRE ATT&CK T1566 Phishing"},
		Campaigns:       []string{"Campaign evil"},
		Authentication:  []string{"spf=fail", "dmarc=fail"},
		Recommendations: []string{"Verify the sender out of band."},
		Limitations:     []string{"Passive collection only."},
	}
}

func TestAllTypesAndFormats(t *testing.T) {
	e := Engine{}
	for _, typ := range Types() {
		for _, format := range Formats() {
			body, err := e.Generate(sample(), typ, format)
			if err != nil || len(body) < 40 {
				t.Fatalf("%s/%s: %d bytes, err %v", typ, format, len(body), err)
			}
			if bytes.Contains(body, []byte("https://evil.test")) || bytes.Contains(body, []byte("evil.test")) {
				t.Fatalf("%s/%s leaked a live indicator: %s", typ, format, body)
			}
			if format == FormatPDF && !bytes.HasPrefix(body, []byte("%PDF")) {
				t.Fatal("PDF is not a PDF")
			}
			if format == FormatHTML && !bytes.Contains(body, []byte("<h1>")) {
				t.Fatal("HTML missing heading")
			}
		}
	}
}

func TestJSONStructure(t *testing.T) {
	body, err := RenderJSON(sample(), TypeExecutive)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ReportType string `json:"report_type"`
		Sections   []struct {
			Title string   `json:"Title"`
			Lines []string `json:"Lines"`
		} `json:"sections"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	if v.ReportType != "executive" || len(v.Sections) < 5 {
		t.Fatalf("bad JSON report: %+v", v)
	}
}

func TestHTMLAndMarkdownEscaping(t *testing.T) {
	in := sample()
	in.Title = "<script>alert(1)</script>"
	h := string(RenderHTML(in, TypeSOC))
	if strings.Contains(h, "<script>alert") {
		t.Fatal("HTML not escaped")
	}
	m := string(RenderMarkdown(in, TypeDFIR))
	if !strings.Contains(m, "# ") || !strings.Contains(m, "## Findings") {
		t.Fatal("markdown structure missing")
	}
}

func TestDeterminismAndConcurrency(t *testing.T) {
	e := Engine{}
	first, _ := e.Generate(sample(), TypeDFIR, FormatHTML)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := e.Generate(sample(), TypeDFIR, FormatHTML)
			if err != nil || !bytes.Equal(got, first) {
				t.Error("nondeterministic report")
			}
		}()
	}
	wg.Wait()
}

func TestUnsupportedFormat(t *testing.T) {
	if _, err := (Engine{}).Generate(sample(), TypeSOC, Format("yaml")); err == nil {
		t.Fatal("unsupported format accepted")
	}
}

func BenchmarkGenerate(b *testing.B) {
	e := Engine{}
	in := sample()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = e.Generate(in, TypeExecutive, FormatHTML)
	}
}
