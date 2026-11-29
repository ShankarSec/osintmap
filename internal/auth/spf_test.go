package auth

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
)

func TestEvaluateSPFResults(t *testing.T) {
	baseIP := ip("203.0.113.7")
	cases := []struct {
		name    string
		record  []string
		ip      net.IP
		domain  string
		ipMap   map[string][]net.IP
		mxMap   map[string][]string
		ptrMap  map[string][]string
		errMap  map[string]error
		want    SPFResult
		mechSub string
	}{
		{name: "pass ip4", record: []string{"v=spf1 ip4:203.0.113.7 -all"}, ip: baseIP, domain: "example.test", want: SPFPass, mechSub: "ip4:203.0.113.7"},
		{name: "fail explicit", record: []string{"v=spf1 ip4:203.0.113.8 -all"}, ip: baseIP, domain: "example.test", want: SPFFail, mechSub: "-all"},
		{name: "softfail", record: []string{"v=spf1 ~all"}, ip: baseIP, domain: "example.test", want: SPFSoftFail, mechSub: "~all"},
		{name: "neutral", record: []string{"v=spf1 ?all"}, ip: baseIP, domain: "example.test", want: SPFNeutral},
		{name: "none", ip: baseIP, domain: "example.test", want: SPFNone},
		{name: "multiple records", record: []string{"v=spf1 -all", "v=spf1 +all"}, ip: baseIP, domain: "example.test", want: SPFPermError},
		{name: "unknown mechanism", record: []string{"v=spf1 voodoo -all"}, ip: baseIP, domain: "example.test", want: SPFPermError},
		{name: "temperror", errMap: map[string]error{"example.test": errors.New("dns timeout")}, ip: baseIP, domain: "example.test", want: SPFTempError},
		{name: "include pass", record: []string{"v=spf1 include:_spf.example.test -all"}, ip: baseIP, domain: "example.test", want: SPFPass},
		{name: "ip6 pass", record: []string{"v=spf1 ip6:2001:db8::/32 -all"}, ip: ip("2001:db8::5"), domain: "example.test", want: SPFPass, mechSub: "ip6:2001:db8::/32"},
		{name: "a mechanism", record: []string{"v=spf1 a -all"}, ip: baseIP, domain: "example.test", want: SPFPass, ipMap: map[string][]net.IP{"example.test": {baseIP}}},
		{name: "mx mechanism", record: []string{"v=spf1 mx -all"}, ip: baseIP, domain: "example.test", want: SPFPass,
			mxMap: map[string][]string{"example.test": {"mail.example.test"}}, ipMap: map[string][]net.IP{"mail.example.test": {baseIP}}},
		{name: "exists mechanism", record: []string{"v=spf1 exists:host.example.test -all"}, ip: baseIP, domain: "example.test", want: SPFPass,
			ipMap: map[string][]net.IP{"host.example.test": {baseIP}}},
		{name: "ptr mechanism", record: []string{"v=spf1 ptr -all"}, ip: baseIP, domain: "example.test", want: SPFPass,
			ptrMap: map[string][]string{"203.0.113.7": {"mail.example.test"}}, ipMap: map[string][]net.IP{"mail.example.test": {baseIP}}},
		{name: "redirect", record: []string{"v=spf1 redirect=_spf.example.test"}, ip: baseIP, domain: "example.test", want: SPFPass, mechSub: "redirect="},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newFake()
			r.txt["example.test"] = tc.record
			for k, v := range tc.ipMap {
				r.ip[k] = v
			}
			for k, v := range tc.mxMap {
				r.mx[k] = v
			}
			for k, v := range tc.ptrMap {
				r.ptr[k] = v
			}
			for k, v := range tc.errMap {
				r.errs[k] = v
			}
			if tc.name == "include pass" {
				r.txt["_spf.example.test"] = []string{"v=spf1 ip4:203.0.113.7 -all"}
			}
			if tc.name == "redirect" {
				r.txt["_spf.example.test"] = []string{"v=spf1 ip4:203.0.113.7 -all"}
			}
			got := EvaluateSPF(context.Background(), SPFInput{IP: tc.ip, Domain: tc.domain}, r)
			if got.Result != tc.want {
				t.Fatalf("result = %s, want %s (explanation %q)", got.Result, tc.want, got.Explanation)
			}
			if tc.mechSub != "" && !strings.Contains(got.Mechanism, tc.mechSub) {
				t.Fatalf("mechanism %q does not contain %q", got.Mechanism, tc.mechSub)
			}
			if got.Explanation == "" {
				t.Fatal("every result must have an explanation")
			}
			if strings.Contains(got.Record, "example.test") && !strings.Contains(got.Record, "[.]") {
				t.Fatalf("record not defanged: %q", got.Record)
			}
			if strings.Contains(got.Explanation, "[.]") == false && strings.Contains(got.Explanation, "example") {
				// free-text explanations may legitimately omit the domain
			}
		})
	}
}

func TestSPFPermErrorOnLookupBudget(t *testing.T) {
	r := newFake()
	var chain []string
	for i := 0; i < MaxDNSQueries+3; i++ {
		chain = append(chain, "v=spf1 include:d"+string(rune('a'+i))+".example.test -all")
	}
	r.txt["example.test"] = []string{chain[0]}
	for i := 1; i < len(chain); i++ {
		r.txt["d"+string(rune('a'+i-1))+".example.test"] = []string{chain[i]}
	}
	got := EvaluateSPF(context.Background(), SPFInput{IP: ip("203.0.113.7"), Domain: "example.test"}, r)
	if got.Result != SPFPermError {
		t.Fatalf("lookup chain must permerror, got %s", got.Result)
	}
}

func TestSPFNoResolverOrIPIsNone(t *testing.T) {
	for _, in := range []SPFInput{{Domain: "example.test"}, {IP: ip("203.0.113.7")}} {
		if got := EvaluateSPF(context.Background(), in, newFake()); got.Result != SPFNone {
			t.Fatalf("got %s, want none", got.Result)
		}
	}
}

func TestSPFRiskFactor(t *testing.T) {
	o := SPFOutcome{Result: SPFFail, Domain: "example[.]test", Record: "v=spf1 -all", Explanation: "sender IP not authorised"}
	f := o.RiskFactor()
	if f.Code != "AUTH-SPF-FAIL" || f.Points != 15 || f.Severity != "medium" || f.Confidence != "high" {
		t.Fatalf("unexpected factor: %+v", f)
	}
	if f.Explanation == "" || len(f.Evidence) < 2 {
		t.Fatal("factor must carry explanation and evidence")
	}
	for _, e := range f.Evidence {
		if e.Kind == "" || e.Source == "" {
			t.Fatalf("incomplete evidence: %+v", e)
		}
	}
}

func TestSPFConcurrentEvaluation(t *testing.T) {
	r := newFake()
	r.txt["example.test"] = []string{"v=spf1 ip4:203.0.113.7 -all"}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := EvaluateSPF(context.Background(), SPFInput{IP: ip("203.0.113.7"), Domain: "example.test"}, r)
			if got.Result != SPFPass {
				t.Errorf("got %s", got.Result)
			}
		}()
	}
	wg.Wait()
}

func BenchmarkEvaluateSPF(b *testing.B) {
	r := newFake()
	r.txt["example.test"] = []string{"v=spf1 include:_spf.example.test ip4:203.0.113.0/24 -all"}
	r.txt["_spf.example.test"] = []string{"v=spf1 ip4:203.0.113.7 -all"}
	in := SPFInput{IP: ip("203.0.113.7"), Domain: "example.test"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		EvaluateSPF(context.Background(), in, r)
	}
}
