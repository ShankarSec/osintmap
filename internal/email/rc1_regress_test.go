package email

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// BUG-022: every checked-in fixture now has an explicit verdict oracle. Six
// of the eight previously had none, so scoring drift could not be detected.
func TestFixtureVerdictOracle(t *testing.T) {
	cases := []struct {
		file     string
		min, max int
		verdict  string
	}{
		{"clean.eml", 0, 0, VerdictClean},
		{"dkim-valid.eml", 5, 5, VerdictClean},
		{"dkim-tampered-body.eml", 5, 5, VerdictClean},
		{"dkim-tampered-header.eml", 5, 5, VerdictClean},
		{"phish-other-campaign.eml", 0, 0, VerdictClean},
		{"phish-paypal-1.eml", 100, 100, VerdictPhishing},
		{"phish-paypal-2.eml", 100, 100, VerdictPhishing},
	}
	for _, tc := range cases {
		r := analyze(t, tc.file, Options{})
		if r.Score < tc.min || r.Score > tc.max || r.Verdict != tc.verdict {
			t.Errorf("%s: score %d verdict %s, want %d-%d %s", tc.file, r.Score, r.Verdict, tc.min, tc.max, tc.verdict)
		}
	}
	if r := analyze(t, "not-an-email.eml", Options{}); r.Error == "" {
		t.Error("not-an-email.eml must be rejected")
	}
}

// BUG-011 regression: verified DKIM body/header tampering must reach
// Suspicious, not stay at the flat 12-point "invalid signature" penalty.
func TestDKIMTamperingReachesSuspicious(t *testing.T) {
	o := Options{DKIMLookup: dkimStub(t)}
	for _, name := range []string{"dkim-tampered-body.eml", "dkim-tampered-header.eml"} {
		r := analyze(t, name, o)
		if r.Score < SuspiciousFrom || r.Verdict != VerdictSuspicious {
			t.Errorf("%s: tampering not escalated: %d %s", name, r.Score, r.Verdict)
		}
	}
}

// BUG-010 regression: an expired signature is a PERMFAIL (RFC 6376), not a
// cryptographic failure carrying the full 12-point penalty.
func TestExpiredDKIMIsPermError(t *testing.T) {
	r := AnalyzeFile(context.Background(),
		"/home/kali/tools/osintmap/osintmap-test/emails/phishing_pot/email/sample-9229.eml",
		Options{DKIMLookup: func(context.Context, string) ([]string, error) { return nil, nil }})
	if r.Error != "" {
		t.Skipf("adjacent corpus not available: %s", r.Error)
	}
	if len(r.Auth.DKIMChecked) != 1 || r.Auth.DKIMChecked[0].Result != "permerror" {
		t.Fatalf("expired signature not classified as permerror: %+v", r.Auth.DKIMChecked)
	}
	for _, reason := range r.Reasons {
		if strings.Contains(strings.ToLower(reason.Text), "signature expired") && reason.Points > 4 {
			t.Fatalf("expired signature over-penalised: %+v", reason)
		}
	}
}

// BUG-014 regression: an empty Authentication-Results header must not panic.
func TestEmptyAuthenticationResultsDoesNotPanic(t *testing.T) {
	raw := []byte("Authentication-Results:\r\nFrom: a@example.test\r\nTo: b@example.net\r\nSubject: x\r\nDate: Mon, 09 Nov 2026 12:00:00 +0000\r\nMessage-ID: <x@example.test>\r\n\r\nbody\r\n")
	r := AnalyzeBytes(context.Background(), raw, "empty-ar.eml", Options{})
	if r.Error != "" || r.Verdict == "" {
		t.Fatalf("analysis failed: %+v", r)
	}
}

// BUG-015 regression: punycode-host must be scored once, not 4 + 8.
func TestPunycodeHostScoredOnce(t *testing.T) {
	html := "text/html; charset=utf-8"
	s := sc{
		name: "puny", from: `From: "Test" <a@example.test>`, extra: authPass("example.test") + fmt.Sprintf(rcv, "example.test", "198.51.100.9"), ctype: html,
		body: `<a href="http://xn--80ak6aa92e.com/login">login</a>`,
	}
	r := AnalyzeBytes(context.Background(), build(s, 0), "puny.eml", Options{})
	count := 0
	for _, reason := range r.Reasons {
		if strings.Contains(reason.Text, "punycode-host") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("punycode-host scored %d times: %+v", count, r.Reasons)
	}
}

// BUG-017 regression: Google Groups is a legitimate Google sender, not a
// brand-impersonation signal.
func TestGoogleGroupsNotBrandImpersonation(t *testing.T) {
	html := "text/html; charset=utf-8"
	s := sc{
		name: "groups", from: `From: "Google Groups" <news@googlegroups.com>`, extra: authPass("googlegroups.com") + fmt.Sprintf(rcv, "googlegroups.com", "198.51.100.40"), ctype: html,
		body: `<p>Group digest</p><a href="https://groups.google.com/g/example">View</a>`,
	}
	r := AnalyzeBytes(context.Background(), build(s, 0), "groups.eml", Options{})
	for _, reason := range r.Reasons {
		if strings.Contains(reason.Text, "impersonates brand") || strings.Contains(reason.Text, "embeds the brand name") {
			t.Fatalf("legitimate Google Groups flagged: %+v", reason)
		}
	}
}

// BUG-009 regression: DMARC alignment must use canonical domains. The SPF
// outcome is defanged for display, so EvaluateDMARC must receive a refanged
// copy or it reports DMARC_ALIGNMENT_FAIL for a genuinely aligned message.
func TestDefangedDomainDoesNotBreakDMARCAlignment(t *testing.T) {
	res := sprint2Resolver()
	res.txt["example.com"] = []string{"v=spf1 ip4:203.0.113.25 -all"}
	res.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=reject"}
	r := AnalyzeFile(context.Background(), filepath.Join(td, "clean.eml"), Options{AuthResolver: res})
	if r.AuthIndependent == nil {
		t.Fatal("independent assessment not attached")
	}
	if !r.AuthIndependent.DMARC.SPFAligned || r.AuthIndependent.DMARC.Verdict != "DMARC_PASS" {
		t.Fatalf("alignment broken by defanging: %+v", r.AuthIndependent.DMARC)
	}
}
