package email

import (
	"context"
	"fmt"
	"sort"
	"testing"
)

// legacyTotal is a verbatim copy of the pre-refactor e-mail scorer.
func legacyTotal(by map[string][]Reason) (int, []Reason) {
	var all []Reason
	sum := 0
	for _, cat := range catOrder {
		rs := by[cat]
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Points > rs[j].Points })
		got := 0
		for _, r := range rs {
			got += r.Points
			all = append(all, Reason{Category: cat, Points: r.Points, Text: fmt.Sprintf("+%d %s: %s", r.Points, cat, r.Text)})
		}
		if got > caps[cat] {
			all = append(all, Reason{Category: cat, Text: fmt.Sprintf("cap: %s limited to %d points (would have been %d)", cat, caps[cat], got)})
			got = caps[cat]
		}
		sum += got
	}
	if sum > 100 {
		sum = 100
	}
	return sum, all
}

func TestEmailScorerMatchesLegacyOracle(t *testing.T) {
	sc := newScorer()
	legacy := map[string][]Reason{}
	add := func(cat string, pts int, text string) {
		sc.add(cat, pts, text)
		legacy[cat] = append(legacy[cat], Reason{Category: cat, Points: pts, Text: text})
	}
	// Deliberately exceed several caps and include ties to test stable order.
	add("Authentication", 15, "SPF failed: the sending server is not authorised")
	add("Authentication", 20, "DMARC failed: From domain is not authenticated")
	add("Authentication", 12, "DKIM signature by evil.test did not verify: body hash mismatch")
	add("Authentication", 8, "SPF soft-failed")
	add("Spoofing", 30, "sender domain paypa1.test is a look-alike (homoglyph)")
	add("Spoofing", 25, "display name impersonates brand \"PayPal\"")
	add("Spoofing", 12, "Reply-To points to a different domain (gmail[.]com)")
	add("Links", 20, "link text shows a different destination than the real target (paypa1[.]test)")
	add("Links", 8, "bidi-control: paypa1[.]test")
	add("Links", 8, "mixed-script-host: paypa1[.]test")
	add("Attachments", 35, "executable or script attachment: invoice[.]pdf[.]exe")
	add("Attachments", 30, "double file extension: invoice[.]pdf[.]exe")
	add("Content", 15, "pressure/credential/payment wording (urgency, credential)")
	add("Content", 2, "no Message-ID header")

	gotScore, gotReasons := sc.total()
	wantScore, wantReasons := legacyTotal(legacy)
	if gotScore != wantScore || fmt.Sprint(gotReasons) != fmt.Sprint(wantReasons) {
		t.Fatalf("legacy scorer changed:\n got %d %v\nwant %d %v", gotScore, gotReasons, wantScore, wantReasons)
	}
	if gotScore != 100 {
		t.Fatalf("expected capped score 100, got %d", gotScore)
	}
}

func TestResultAssessmentOnRealFixtures(t *testing.T) {
	for _, name := range []string{"clean.eml", "phish-paypal-1.eml", "dkim-tampered-header.eml"} {
		r := AnalyzeFile(context.Background(), "../../testdata/emails/"+name, Options{})
		if r.Error != "" {
			t.Fatalf("%s: %s", name, r.Error)
		}
		a := r.Assessment()
		if a == nil {
			t.Fatalf("%s: no assessment", name)
		}
		if a.Score != r.Score || a.Verdict != r.Verdict {
			t.Fatalf("%s: assessment %d/%s vs result %d/%s", name, a.Score, a.Verdict, r.Score, r.Verdict)
		}
		if a.Confidence == "" || a.Severity == "" {
			t.Fatalf("%s: incomplete assessment %+v", name, a)
		}
		if r.Score > 0 && len(a.Factors) == 0 {
			t.Fatalf("%s: scored message has no factors", name)
		}
		if len(a.Factors) < len(r.Findings)/2 {
			t.Fatalf("%s: factors=%d findings=%d", name, len(a.Factors), len(r.Findings))
		}
		if a.Subject.Kind != "email" || a.Subject.ID != r.ID {
			t.Fatalf("%s: subject %+v", name, a.Subject)
		}
		// Cap rows and rule rows must stay distinguishable.
		for _, f := range a.Factors {
			if f.Code == "" && !f.IsCap() {
				t.Fatalf("%s: factor without code %+v", name, f)
			}
		}
	}
}
