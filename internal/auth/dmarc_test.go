package auth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"osintmap/internal/scoring"
)

func TestEvaluateDMARC(t *testing.T) {
	cases := []struct {
		name     string
		record   []string
		from     string
		spf      SPFOutcome
		dkim     []DKIMAuthInput
		err      error
		wantVer  string
		wantPol  string
		wantSPF  bool
		wantDKIM bool
	}{
		{
			name: "pass via spf", record: []string{"v=DMARC1; p=reject"}, from: "example.test",
			spf: SPFOutcome{Result: SPFPass, Domain: "example.test"}, wantVer: "DMARC_PASS", wantPol: "reject", wantSPF: true,
		},
		{
			name: "pass via relaxed dkim", record: []string{"v=DMARC1; p=quarantine"}, from: "example.test",
			dkim:    []DKIMAuthInput{{Domain: "mail.example.test", Result: "pass", AlignedWithFrom: true}},
			wantVer: "DMARC_PASS", wantPol: "quarantine", wantDKIM: true,
		},
		{
			name: "alignment fail", record: []string{"v=DMARC1; p=reject"}, from: "example.test",
			spf:     SPFOutcome{Result: SPFPass, Domain: "other.test"},
			dkim:    []DKIMAuthInput{{Domain: "other.test", Result: "pass"}},
			wantVer: "DMARC_ALIGNMENT_FAIL", wantPol: "reject",
		},
		{
			name: "fail no auth", record: []string{"v=DMARC1; p=reject"}, from: "example.test",
			spf: SPFOutcome{Result: SPFFail, Domain: "example.test"}, wantVer: "DMARC_FAIL",
		},
		{
			name: "policy missing", from: "example.test", wantVer: "DMARC_POLICY_MISSING", wantPol: "missing",
		},
		{
			name: "policy weak", record: []string{"v=DMARC1; p=none; pct=50"}, from: "example.test",
			spf: SPFOutcome{Result: SPFPass, Domain: "other.test"}, wantVer: "DMARC_ALIGNMENT_FAIL", wantPol: "none",
		},
		{
			// Regression: RFC 7489 records frequently omit the space after ';'.
			name: "compact record passes via spf", record: []string{"v=DMARC1;p=reject"}, from: "example.test",
			spf: SPFOutcome{Result: SPFPass, Domain: "example.test"}, wantVer: "DMARC_PASS", wantPol: "reject", wantSPF: true,
		},
		{
			name: "compact record with pct", record: []string{"v=DMARC1;p=quarantine;pct=50"}, from: "example.test",
			spf: SPFOutcome{Result: SPFPass, Domain: "example.test"}, wantVer: "DMARC_PASS", wantPol: "quarantine", wantSPF: true,
		},
		{
			name: "strict spf alignment fails", record: []string{"v=DMARC1; p=reject; aspf=s"}, from: "example.test",
			spf: SPFOutcome{Result: SPFPass, Domain: "mail.example.test"}, wantVer: "DMARC_ALIGNMENT_FAIL",
		},
		{
			name: "multiple records", record: []string{"v=DMARC1; p=reject", "v=DMARC1; p=none"}, from: "example.test",
			wantVer: "DMARC_PTERMERROR", wantPol: "invalid",
		},
		{
			name: "temperror", err: errors.New("dns failure"), from: "example.test", wantVer: "DMARC_TEMPERROR",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newFake()
			r.txt["_dmarc.example.test"] = tc.record
			if tc.err != nil {
				r.errs["_dmarc.example.test"] = tc.err
			}
			got := EvaluateDMARC(context.Background(), DMARCInput{FromDomain: tc.from, SPF: tc.spf, DKIM: tc.dkim}, r)
			if got.Verdict != tc.wantVer {
				t.Fatalf("verdict = %s, want %s (%s)", got.Verdict, tc.wantVer, got.Explanation)
			}
			if tc.wantPol != "" && got.Policy != tc.wantPol {
				t.Fatalf("policy = %s, want %s", got.Policy, tc.wantPol)
			}
			if got.SPFAligned != tc.wantSPF || got.DKIMAligned != tc.wantDKIM {
				t.Fatalf("alignment spf=%t dkim=%t", got.SPFAligned, got.DKIMAligned)
			}
			if got.Explanation == "" {
				t.Fatal("every verdict needs an explanation")
			}
			if strings.Contains(got.Domain, "example.test") {
				t.Fatalf("domain must be defanged: %q", got.Domain)
			}
			if strings.Contains(got.Record, "example.test") && !strings.Contains(got.Record, "[.]") {
				t.Fatalf("record must be defanged: %q", got.Record)
			}
		})
	}
}

func TestDMARCRiskFactors(t *testing.T) {
	cases := []struct {
		out  DMARCOutcome
		code string
	}{
		{DMARCOutcome{Verdict: "DMARC_FAIL", Policy: "reject"}, "AUTH-DMARC-FAIL"},
		{DMARCOutcome{Verdict: "DMARC_ALIGNMENT_FAIL", Policy: "reject"}, "AUTH-DMARC-ALIGNMENT-FAIL"},
		{DMARCOutcome{Verdict: "DMARC_PASS", Policy: "missing"}, "AUTH-DMARC-POLICY-MISSING"},
		{DMARCOutcome{Verdict: "DMARC_PASS", Policy: "none", PCT: 50}, "AUTH-DMARC-POLICY-WEAK"},
	}
	for _, tc := range cases {
		fs := tc.out.RiskFactors()
		if len(fs) == 0 {
			t.Fatalf("no factors for %+v", tc.out)
		}
		found := false
		for _, f := range fs {
			if f.Code == tc.code {
				found = true
				if f.Severity == "" || f.Confidence == "" || f.Explanation == "" || len(f.Evidence) == 0 {
					t.Fatalf("incomplete factor: %+v", f)
				}
			}
		}
		if !found {
			t.Fatalf("missing code %s in %+v", tc.code, fs)
		}
	}
}

func TestAssessUsesSharedFramework(t *testing.T) {
	spf := SPFOutcome{Result: SPFFail, Domain: "example[.]test", Record: "v=spf1 -all", Explanation: "sender IP not authorised"}
	dm := DMARCOutcome{Verdict: "DMARC_FAIL", Policy: "reject", Domain: "example[.]test", Explanation: "no aligned auth"}
	dkim := []DKIMObservation{{Domain: "example.test", Selector: "sel", Algorithm: "rsa-sha256", Result: "fail", Reason: "signed Subject header modified"}}
	a := Assess(scoring.Subject{Kind: "email-auth", ID: "abc"}, spf, dm, dkim)
	if a == nil || a.Subject.Kind != "email-auth" || len(a.Factors) < 3 {
		t.Fatalf("unexpected assessment: %+v", a)
	}
	if a.Score < 0 || a.Score > 100 || a.Confidence == "" || a.Explanation == "" {
		t.Fatalf("incomplete assessment: %+v", a)
	}
	codes := map[string]bool{}
	for _, f := range a.Factors {
		if f.IsCap() {
			continue
		}
		codes[f.Code] = true
		if f.Category != "Authentication" || f.Explanation == "" || len(f.Evidence) == 0 {
			t.Fatalf("factor missing contract fields: %+v", f)
		}
	}
	for _, want := range []string{"AUTH-SPF-FAIL", "AUTH-DMARC-FAIL", "AUTH-DKIM-HEADER-TAMPER"} {
		if !codes[want] {
			t.Fatalf("missing %s; got %v", want, codes)
		}
	}
}

func TestBuildTimeline(t *testing.T) {
	spf := SPFOutcome{Result: SPFFail, Mechanism: "-all", Explanation: "sender IP not authorised"}
	dm := DMARCOutcome{Result: "fail", Verdict: "DMARC_FAIL", Policy: "reject", SPFAligned: false, Explanation: "not authenticated"}
	a := Assess(scoring.Subject{Kind: "email-auth", ID: "x"}, spf, dm, nil)
	tl := AssessmentTimeline("user@example.test", spf, nil, dm, a)
	if len(tl.Rows) < 5 {
		t.Fatalf("too few rows: %d", len(tl.Rows))
	}
	stages := map[string]TimelineRow{}
	for _, r := range tl.Rows {
		stages[r.Stage] = r
		for _, v := range []string{r.Sender, r.SPF, r.DKIM, r.DMARC, r.Alignment, r.Verdict, r.Risk, r.Explanation} {
			if strings.Contains(v, "example.test") {
				t.Fatalf("timeline value not defanged: %q", v)
			}
		}
	}
	for _, stage := range []string{"sender", "spf", "dmarc", "alignment", "verdict"} {
		if _, ok := stages[stage]; !ok {
			t.Fatalf("missing stage %s", stage)
		}
	}
	if stages["spf"].Verdict != "FAIL" || stages["verdict"].Verdict != "DMARC_FAIL" {
		t.Fatalf("unexpected verdicts: %+v", stages)
	}
}
