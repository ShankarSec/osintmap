package auth

import (
	"context"
	"testing"
)

// BUG-012 regression: RFC 7208 requires a value on ip4/ip6. Without it the
// connecting IP was substituted and any sender passed "v=spf1 ip4 -all".
func TestBareIPMechanismsRejected(t *testing.T) {
	for _, record := range []string{"v=spf1 ip4 -all", "v=spf1 ip6 -all"} {
		r := newFake()
		r.txt["example.test"] = []string{record}
		got := EvaluateSPF(context.Background(), SPFInput{IP: ip("203.0.113.99"), Domain: "example.test"}, r)
		if got.Result != SPFPermError {
			t.Errorf("%s: got %s, want permerror", record, got.Result)
		}
	}
}

// BUG-013 regression: RFC 7489 makes p= mandatory for the organisational
// domain; sp= must not be used as a substitute.
func TestDMARCMissingPNotFallbackToSP(t *testing.T) {
	r := newFake()
	r.txt["_dmarc.example.test"] = []string{"v=DMARC1; sp=reject"}
	got := EvaluateDMARC(context.Background(), DMARCInput{FromDomain: "example.test"}, r)
	if got.Result != "permerror" || got.Policy != "invalid" {
		t.Fatalf("invalid record accepted: %+v", got)
	}
}

// BUG-016 regression: an oversized l= tag is a malformed signature, not body
// tampering. It must not be classified as AUTH-DKIM-BODY-TAMPER.
func TestBodyLengthTagIsNotTampering(t *testing.T) {
	verdict, points, _, _, _, _ := dkimVerdict(DKIMObservation{Result: "fail", Reason: "body length tag exceeds body"}, "example.test")
	if verdict == "AUTH-DKIM-BODY-TAMPER" || points != 12 {
		t.Fatalf("misclassified l= tag: %s/%d", verdict, points)
	}
}
