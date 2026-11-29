package correlate

import (
	"strings"
	"testing"

	"osintmap/internal/model"
)

func f(cat, sev, asset, title string) model.Finding {
	return model.Finding{ID: "F1", Category: cat, Severity: sev, Asset: asset, Title: title, Evidence: []string{"E-1"}}
}

func find(cs []model.Correlation, rule string) *model.Correlation {
	for i := range cs {
		if cs[i].Rule == rule {
			return &cs[i]
		}
	}
	return nil
}

func TestNeedsTwoIndependentObservations(t *testing.T) {
	// leaks alone, weak mail alone: no correlation
	if got := Run(&model.Snapshot{Findings: []model.Finding{f("leaks", "high", "example.com", "Credentials exposed")}}); len(got) != 0 {
		t.Fatalf("leaks alone: %+v", got)
	}
	if got := Run(&model.Snapshot{Findings: []model.Finding{f("email-auth", "medium", "example.com", "No DMARC")}}); len(got) != 0 {
		t.Fatalf("mail alone: %+v", got)
	}
}

func TestLeakPlusWeakMail(t *testing.T) {
	s := &model.Snapshot{Findings: []model.Finding{
		f("leaks", "high", "example.com", "Credentials exposed"),
		f("email-auth", "medium", "example.com", "SPF is neutral (?all)"),
		f("email-auth", "medium", "example.com", "SPF could not be evaluated"), // must be ignored as basis
	}}
	c := find(Run(s), "leak-plus-weak-mail-auth")
	if c == nil || c.Severity != model.SevHigh || c.Confidence != "medium" || c.ID != "C001" {
		t.Fatalf("%+v", c)
	}
	for _, b := range c.Basis {
		if strings.Contains(b, "could not be evaluated") {
			t.Error("unevaluated SPF must not be a basis")
		}
	}
	if len(c.Frameworks) == 0 || len(c.Caveats) == 0 {
		t.Error("frameworks and caveats expected")
	}
}

func TestLookalikeMailRule(t *testing.T) {
	cand := func(owned bool, mx []string, lvl string) model.LookalikeCandidate {
		return model.LookalikeCandidate{Domain: "exmple.com", Registered: true, LikelyOwned: owned, MX: mx, Level: lvl, FreshCert: true}
	}
	run := func(c model.LookalikeCandidate, rewrite bool) *model.Correlation {
		return find(Run(&model.Snapshot{Lookalikes: &model.LookalikeScan{Candidates: []model.LookalikeCandidate{c}, ResolverRewritesNXDOMAIN: rewrite}}), "lookalike-can-send-mail")
	}
	if c := run(cand(false, []string{"mail.x."}, "high"), false); c == nil || c.Severity != model.SevHigh || c.Confidence != "medium" {
		t.Fatalf("%+v", c)
	}
	if run(cand(true, []string{"mail.x."}, "high"), false) != nil {
		t.Error("owned look-alike must not correlate")
	}
	if run(cand(false, nil, "high"), false) != nil {
		t.Error("no MX: no correlation")
	}
	if c := run(cand(false, []string{"m."}, "high"), true); c == nil || c.Confidence != "low" {
		t.Errorf("rewriting resolver must lower confidence: %+v", c)
	}
}

func TestTakeoverOnSensitiveHostNeedsSameAsset(t *testing.T) {
	s := &model.Snapshot{Findings: []model.Finding{
		f("takeover", "high", "vpn.example.com", "Possible subdomain takeover (Heroku)"),
		f("exposure", "low", "vpn.example.com", "Sensitive-sounding host is publicly resolvable"),
		f("takeover", "high", "blog.example.com", "Possible subdomain takeover (Heroku)"),
	}}
	cs := Run(s)
	n := 0
	for _, c := range cs {
		if c.Rule == "takeover-on-sensitive-host" {
			n++
			if !strings.Contains(c.Title, "vpn.example.com") {
				t.Errorf("wrong asset: %s", c.Title)
			}
		}
	}
	if n != 1 {
		t.Fatalf("want 1, got %d", n)
	}
}

func TestExpiredDomainNeedsMail(t *testing.T) {
	s := &model.Snapshot{Findings: []model.Finding{f("registration", "high", "example.com", "Domain expires in under 7 days")}}
	if find(Run(s), "expiring-domain-with-mail") != nil {
		t.Error("no MX: no correlation")
	}
	s.Apex.MX = []string{"10 mail.example.com"}
	if find(Run(s), "expiring-domain-with-mail") == nil {
		t.Error("expected correlation")
	}
	s.Apex.MX = []string{"0 "} // null MX
	if find(Run(s), "expiring-domain-with-mail") != nil {
		t.Error("null MX is not mail")
	}
}

func TestIncompleteCollectionCaveatAndDeterminism(t *testing.T) {
	s := &model.Snapshot{
		Sources: []model.SourceResult{{Name: "crtsh", Error: "boom"}, {Name: "certspotter", Partial: true}},
		Findings: []model.Finding{
			f("leaks", "high", "example.com", "Credentials exposed"),
			f("email-auth", "medium", "example.com", "SPF is neutral (?all)"),
			f("leaks", "medium", "a.example.com", "Infostealer"),
			f("exposure", "low", "vpn.example.com", "Sensitive-sounding host is publicly resolvable"),
		},
	}
	a, b := Run(s), Run(s)
	if len(a) < 2 {
		t.Fatalf("expected 2+ correlations, got %d", len(a))
	}
	for i := range a {
		if a[i].ID != b[i].ID || strings.Join(a[i].Basis, ",") != strings.Join(b[i].Basis, ",") {
			t.Fatal("non-deterministic")
		}
		last := a[i].Caveats[len(a[i].Caveats)-1]
		if !strings.Contains(last, "crtsh") || !strings.Contains(last, "certspotter") {
			t.Errorf("incomplete-collection caveat missing: %q", last)
		}
	}
}

func TestCorrelationDoesNotChangeInput(t *testing.T) {
	s := &model.Snapshot{Findings: []model.Finding{f("leaks", "high", "d", "x"), f("email-auth", "low", "d", "y")}}
	Run(s)
	if s.Risk != nil || s.Correlations != nil {
		t.Fatal("Run must be pure")
	}
}

func TestCategoryRefsAreCopies(t *testing.T) {
	r := CategoryRefs("leaks")
	if len(r) == 0 {
		t.Fatal("no refs")
	}
	r[0].ID = "X"
	if CategoryRefs("leaks")[0].ID == "X" {
		t.Fatal("shared slice")
	}
	if CategoryRefs("nope") != nil && len(CategoryRefs("nope")) != 0 {
		t.Fatal("unknown category must be empty")
	}
}

func TestFrameworkSummary(t *testing.T) {
	if FrameworkSummary(nil) != nil || len(FrameworkSummary(&model.Snapshot{})) != 0 {
		t.Fatal("empty snapshot must give no rows")
	}
	s := &model.Snapshot{Findings: []model.Finding{
		f("leaks", "high", "d", "x"), f("leaks", "medium", "d", "y"), f("tls", "low", "d", "z"),
	}}
	rows := FrameworkSummary(s)
	got := map[string]FrameworkRow{}
	for _, r := range rows {
		got[r.Framework] = r
	}
	// leaks -> ATT&CK + NIST + OWASP; tls -> NIST + OWASP
	if got["MITRE ATT&CK"].Findings != 2 || got["NIST CSF 2.0"].Findings != 3 || got["OWASP Top 10:2021"].Findings != 3 {
		t.Fatalf("counts: %+v", rows)
	}
	if rows[0].Framework != "MITRE ATT&CK" || rows[2].Framework != "OWASP Top 10:2021" {
		t.Fatalf("order: %+v", rows)
	}
	if strings.Join(got["MITRE ATT&CK"].Refs, ",") != "T1078,T1589.001" {
		t.Fatalf("refs: %v", got["MITRE ATT&CK"].Refs)
	}
	// correlation-only refs appear with zero findings
	s2 := &model.Snapshot{Correlations: []model.Correlation{{Frameworks: []model.FrameworkRef{attAcqDom}}}}
	if r := FrameworkSummary(s2); len(r) != 1 || r[0].Findings != 0 || r[0].Refs[0] != "T1583.001" {
		t.Fatalf("%+v", r)
	}
}
