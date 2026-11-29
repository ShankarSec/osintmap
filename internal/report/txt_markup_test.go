package report

import (
	"bytes"
	"strings"
	"testing"

	"osintmap/internal/textsafe"
)

// BUG-007 regression: plain-text reports must never contain HTML markup,
// escaped markup or DOM fragments, even when the underlying snapshot was
// built from hostile third-party HTML.
// BUG-018 regression: evidence targets in human-facing reports must be
// defanged even though evidence.json retains the raw URL for machine use.
func TestEvidenceTargetsDefanged(t *testing.T) {
	d := sample()
	d.Snapshot.Evidence[0].Target = "https://third-party.example/lookup?q=1"
	var buf bytes.Buffer
	if err := RenderTXT(&buf, d); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "https://third-party.example") {
		t.Fatal("TXT report carried a live evidence target")
	}
	if !strings.Contains(buf.String(), "hxxps[:]//third-party[.]example") {
		t.Fatal("defanged evidence target missing")
	}
}

func TestTXTNeverContainsHTML(t *testing.T) {
	d := sample()
	d.Snapshot.Findings[0].Title = `<a href="http://evil.test/login">Verify account</a>`
	d.Snapshot.Assets[1].Web.Title = `&lt;a href="http://evil.test/x"&gt;Click here&lt;/a&gt;`
	d.Snapshot.Assets[1].Web.Redirect = `<script>alert(1)</script>`
	d.Snapshot.Sources[0].Error = `<div class="x">boom</div>`

	var buf bytes.Buffer
	if err := RenderTXT(&buf, d); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, bad := range []string{
		"<a ", "href=", "</a>", "<script", "</script", "<div", "</div>",
		"&lt;", "&gt;", "&amp;", "<span", "<html", "<body",
	} {
		if strings.Contains(got, bad) {
			t.Errorf("TXT report contains markup %q:\n%s", bad, got)
		}
	}
	// Sanitisation must preserve the visible words, not just delete the line.
	if !strings.Contains(got, "Verify account") || !strings.Contains(got, "Click here") {
		t.Error("sanitisation removed report content")
	}
	// Ordinary "less than" comparisons are not HTML and must survive.
	if got := textsafe.TextHTML("score < 30 and 1 > 0"); got != "score < 30 and 1 > 0" {
		t.Errorf("non-HTML comparison altered: %q", got)
	}
}
