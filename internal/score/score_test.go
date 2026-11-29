package score

import (
	"fmt"
	"strings"
	"testing"

	"osintmap/internal/model"
)

func snap(findings ...model.Finding) *model.Snapshot {
	return &model.Snapshot{Domain: "example.com", Assets: []model.Asset{{Name: "example.com"}}, Findings: findings}
}

func f(sev, cat, asset, title string) model.Finding {
	return model.Finding{Severity: sev, Category: cat, Asset: asset, Title: title}
}

func TestNoSaturationFromManyLowFindings(t *testing.T) {
	var fs []model.Finding
	for i := 0; i < 500; i++ {
		fs = append(fs, f("low", "headers", "example.com", fmt.Sprintf("Missing header %d", i)))
	}
	r := Compute(snap(fs...))
	if r.Overall >= 50 || r.Assets[0].Categories[CatExposure] > Caps[CatExposure] {
		t.Fatalf("saturated: %+v", r.Assets[0])
	}
}

func TestCategoryCapsAndBound(t *testing.T) {
	s := snap(
		f("high", "email-auth", "example.com", "SPF allows every sender (+all)"),
		f("high", "email-auth", "example.com", "No DMARC record"),
		f("high", "email-auth", "example.com", "No SPF record"),
		f("high", "takeover", "example.com", "Possible subdomain takeover (x)"),
		f("high", "tls", "example.com", "TLS certificate problem: expired"),
		f("high", "leaks", "example.com", "Employee credentials in infostealer logs"),
	)
	s.Lookalikes = &model.LookalikeScan{Candidates: []model.LookalikeCandidate{
		{Domain: "exmple.com", Registered: true, Level: "high", MX: []string{"mx.x."}},
	}}
	r := Compute(s)
	a := r.Assets[0]
	if a.Categories[CatDNSAuth] != Caps[CatDNSAuth] {
		t.Fatalf("dns/auth not capped: %d", a.Categories[CatDNSAuth])
	}
	if a.Score > 100 || r.Overall > 100 {
		t.Fatal("exceeds 100")
	}
	found := false
	for _, rs := range a.Reasons {
		if strings.Contains(rs.Text, "Active lookalike domain with MX record detected: exmple[.]com") && strings.HasPrefix(rs.Text, "+25 [HIGH]") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing lookalike reason: %+v", a.Reasons)
	}
}

func TestDomainScoreNotAveraged(t *testing.T) {
	s := snap(
		f("high", "takeover", "a.example.com", "Possible subdomain takeover (x)"),
		f("high", "tls", "a.example.com", "TLS certificate problem: expired"),
	)
	for i := 0; i < 300; i++ {
		s.Assets = append(s.Assets, model.Asset{Name: fmt.Sprintf("h%d.example.com", i)})
	}
	s.Assets = append(s.Assets, model.Asset{Name: "a.example.com"})
	r := Compute(s)
	if r.TopAsset != "a.example.com" || r.Overall < r.TopScore {
		t.Fatalf("diluted: %+v", r)
	}
}

func TestPenaltyDiminishesAndIsBounded(t *testing.T) {
	prev := 0
	for k := 1; k <= 200; k++ {
		p := Penalty(k)
		if p < prev || p > MaxPenalty {
			t.Fatalf("k=%d p=%d", k, p)
		}
		prev = p
	}
	if Penalty(0) != 0 || Penalty(1) != 5 || Penalty(200) != MaxPenalty {
		t.Fatal("unexpected values")
	}
	// marginal gain shrinks
	if Penalty(2)-Penalty(1) < Penalty(8)-Penalty(7) {
		t.Fatal("not diminishing")
	}
}

func TestDeterministic(t *testing.T) {
	s := snap(f("medium", "dns", "example.com", "A"), f("medium", "dns", "example.com", "B"), f("low", "tls", "x.example.com", "C"))
	a, b := Compute(s), Compute(s)
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatal("non-deterministic")
	}
}

func TestEmptyAndLevels(t *testing.T) {
	r := Compute(&model.Snapshot{Domain: "example.com"})
	if r.Overall != 0 || r.Level != "none" {
		t.Fatalf("%+v", r)
	}
	if Level(75) != "critical" || Level(50) != "high" || Level(25) != "medium" || Level(1) != "low" {
		t.Fatal("levels")
	}
}

func TestIncompleteScanIsFlagged(t *testing.T) {
	s := &model.Snapshot{Domain: "example.com",
		Assets:  []model.Asset{{Name: "example.com", Type: "apex"}},
		Sources: []model.SourceResult{{Name: "crtsh", Error: "HTTP 503"}}}
	r := Compute(s)
	if len(r.Incomplete) == 0 || !strings.HasPrefix(r.Explanation[0], "INCOMPLETE DATA") {
		t.Fatalf("not flagged: %+v", r)
	}
	s.Sources[0].Error = ""
	if r := Compute(s); len(r.Incomplete) != 0 {
		t.Fatalf("false flag: %+v", r.Incomplete)
	}
}

func TestHighFindingFloorsLevelAndBreadthIsVisible(t *testing.T) {
	one := &model.Snapshot{Domain: "example.com", Assets: []model.Asset{{Name: "a.example.com"}},
		Findings: []model.Finding{{Severity: "high", Category: "takeover", Asset: "a.example.com", Title: "t"}}}
	r := Compute(one)
	if r.Overall != 30 || r.Level != "high" {
		t.Fatalf("a single High finding must read high (score stays 30): %+v", r)
	}
	many := &model.Snapshot{Domain: "example.com"}
	for i := 0; i < 50; i++ {
		h := fmt.Sprintf("h%d.example.com", i)
		many.Assets = append(many.Assets, model.Asset{Name: h})
		many.Findings = append(many.Findings, model.Finding{Severity: "high", Category: "takeover", Asset: h, Title: "t"})
	}
	rm := Compute(many)
	if rm.Overall <= r.Overall || rm.HighRisk != 50 || rm.Penalty != MaxPenalty {
		t.Fatalf("breadth ignored: %+v", rm)
	}
	med := &model.Snapshot{Domain: "example.com", Assets: []model.Asset{{Name: "a.example.com"}},
		Findings: []model.Finding{{Severity: "medium", Category: "tls", Asset: "a.example.com", Title: "t"}}}
	if Compute(med).Level == "high" {
		t.Fatal("a Medium finding must not be raised")
	}
}
