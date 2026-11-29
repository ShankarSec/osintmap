package report

import (
	"bytes"
	"strings"
	"testing"

	"osintmap/internal/model"
)

func TestExecutiveSummaryContent(t *testing.T) {
	d := sample()
	d.Snapshot.Findings = []model.Finding{
		{Severity: "high", Category: "takeover"}, {Severity: "high", Category: "takeover"},
		{Severity: "medium", Category: "email-auth"}, {Severity: "info", Category: "dns"}, {Severity: "low", Category: "headers"},
	}
	d.Snapshot.Risk = &model.RiskReport{Overall: 42, Level: "medium"}
	var b bytes.Buffer
	if err := RenderTXT(&b, d); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	i, j := strings.Index(out, "EXECUTIVE SUMMARY"), strings.Index(out, "DOMAIN (APEX)")
	if i < 0 || j < 0 || i > j {
		t.Fatal("executive summary must precede DOMAIN (APEX)")
	}
	for _, want := range []string{"42/100 (medium)", "high takeover; medium email-auth; low headers", "Address high-severity findings immediately"} {
		if !strings.Contains(out[i:j], want) {
			t.Errorf("missing %q in\n%s", want, out[i:j])
		}
	}
	var h bytes.Buffer
	if err := RenderHTML(&h, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.String(), "42/100") || !strings.Contains(h.String(), "data confidence") {
		t.Error("HTML cards missing")
	}
}

func TestRecommendedActionNeverSaysSafeOnIncompleteData(t *testing.T) {
	if got := recommendedAction(Summary{SourcesFailed: 1}); !strings.Contains(got, "incomplete") {
		t.Errorf("got %q", got)
	}
	if got := recommendedAction(Summary{SourcesPartial: 1}); !strings.Contains(got, "incomplete") {
		t.Errorf("got %q", got)
	}
	if got := recommendedAction(Summary{}); got != "No urgent action required" {
		t.Errorf("got %q", got)
	}
	if got := riskText(Summary{RiskLevel: "none", SourcesFailed: 2}); !strings.Contains(got, "incomplete") {
		t.Errorf("zero score on incomplete data must say so: %q", got)
	}
}
