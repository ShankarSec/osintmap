package analyze

import (
	"reflect"
	"sort"
	"testing"
	"time"

	"osintmap/internal/model"
)

func emailAuthTitles(ap model.Apex) []string {
	ap.NS = append(ap.NS, "ns1.t.test", "ns2.t.test")
	if len(ap.MX) == 0 {
		ap.MX = []string{"10 mx.t.test"}
	}
	var out []string
	s := &model.Snapshot{Domain: "t.test", Apex: ap, Assets: []model.Asset{{Name: "t.test", Alive: true}}}
	for _, f := range Findings(s, time.Now()) {
		if f.Category == "email-auth" {
			out = append(out, f.Title)
		}
	}
	return out
}

func TestEmailAuthClassification(t *testing.T) {
	ok := "v=DMARC1; p=reject"
	tests := []struct {
		name string
		ap   model.Apex
		want []string
	}{
		{"strict", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 include:_spf.google.com -all"}, DMARC: ok, DMARCRecords: 1}, nil},
		{"sp=none is not p=none", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 -all"}, DMARC: "v=DMARC1; p=reject; sp=none", DMARCRecords: 1}, []string{"DMARC subdomain policy is sp=none"}},
		{"sp before p", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 -all"}, DMARC: "v=DMARC1; sp=none; p=reject", DMARCRecords: 1}, []string{"DMARC subdomain policy is sp=none"}},
		{"real p=none", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 -all"}, DMARC: "v=DMARC1; p=none", DMARCRecords: 1}, []string{"DMARC policy is p=none"}},
		{"redirect is a complete policy", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 redirect=_spf.t.test"}, DMARC: ok, DMARCRecords: 1}, nil},
		{"include containing 'all' is not an all mechanism", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 include:spf.smallbiz.test"}, DMARC: ok, DMARCRecords: 1}, []string{"SPF record has no 'all' mechanism"}},
		{"bare all", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 mx all"}, DMARC: ok, DMARCRecords: 1}, []string{"SPF allows every sender (+all)"}},
		{"explicit +all", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 mx +all"}, DMARC: ok, DMARCRecords: 1}, []string{"SPF allows every sender (+all)"}},
		{"neutral", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 mx ?all"}, DMARC: ok, DMARCRecords: 1}, []string{"SPF is neutral (?all)"}},
		{"soft fail", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 mx ~all"}, DMARC: ok, DMARCRecords: 1}, []string{"SPF uses soft-fail (~all)"}},
		{"duplicate SPF", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 -all", "v=spf1 -all"}, DMARC: ok, DMARCRecords: 1}, []string{"Multiple SPF records"}},
		{"duplicate DMARC", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 -all"}, DMARC: ok, DMARCRecords: 2}, []string{"Multiple DMARC records"}},
		{"pct partial", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 -all"}, DMARC: "v=DMARC1; p=quarantine; pct=25", DMARCRecords: 1}, []string{"DMARC enforcement covers only part of the mail"}},
		{"no policy tag", model.Apex{TXT: []string{"x"}, SPF: []string{"v=spf1 -all"}, DMARC: "v=DMARC1; rua=mailto:a@t.test", DMARCRecords: 1}, []string{"DMARC record has no valid policy"}},
		{"genuinely absent", model.Apex{TXT: []string{"x"}}, []string{"No SPF record", "No DMARC record"}},
		// the Bug #1 regression: a FAILED lookup must never read as "absent"
		{"TXT lookup failed", model.Apex{LookupErrors: 1, TXTFailed: true, DMARC: ok, DMARCRecords: 1}, []string{"SPF could not be evaluated"}},
		{"DMARC lookup failed", model.Apex{LookupErrors: 1, DMARCFailed: true, TXT: []string{"x"}, SPF: []string{"v=spf1 -all"}}, []string{"DMARC could not be evaluated"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := emailAuthTitles(tc.ap)
			sort.Strings(got)
			sort.Strings(tc.want)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

// Both DMARC parsers (analyze and auth) must interpret the compact RFC 7489
// form identically. This pins the shared contract without coupling packages.
func TestParseDMARCCompactRecord(t *testing.T) {
	got := parseDMARC("v=DMARC1;p=reject;pct=100")
	if got["p"] != "reject" || got["pct"] != "100" {
		t.Fatalf("compact record not parsed: %#v", got)
	}
}
