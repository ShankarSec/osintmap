package mitre

import (
	"strings"
	"sync"
	"testing"

	"osintmap/internal/scoring"
)

func sampleInput() Input {
	f := func(group, rule, text, conf string, ev ...string) Finding {
		return Finding{Group: group, RuleID: rule, Text: text, Confidence: conf, Evidence: ev, Source: "test"}
	}
	return Input{
		InvestigationID: "INV-1",
		Findings: []Finding{
			f("authentication", "EMAIL-AUTH-003", "SPF failed", "high", "evil[.]example"),
			f("identity", "EMAIL-IDENT-006", "sender domain is a look-alike", "medium", "paypa1[.]com"),
			f("url", "EMAIL-URL-009", "link to look-alike domain", "high", "hxxps[:]//evil[.]example/x"),
			f("attachment", "EMAIL-ATT-004", "macro-enabled Office document", "high", "invoice[.]docm"),
			f("ioc", "IOC-SUSPICIOUS", "username admin observed", "low", "admin"),
			f("campaign", "CAMPAIGN-DETECTED", "shared infrastructure", "medium", "198[.]51[.]100[.]7"),
			f("evidence", "EVIDENCE-RECORDED", "observed infrastructure", "high", "dns"),
			f("story", "STORY-PHISH", "phishing narrative", "medium", "summary"),
		},
		Campaigns: []CampaignRef{{ID: "C-1", Name: "Campaign paypa1", Findings: []Finding{
			f("authentication", "EMAIL-AUTH-006", "DMARC failed", "high", "paypa1[.]com"),
		}}},
	}
}

func TestMappingContract(t *testing.T) {
	r := (Engine{}).Build(sampleInput())
	if len(r.Mappings) == 0 {
		t.Fatal("no mappings")
	}
	ids := map[string]bool{}
	for _, m := range r.Mappings {
		ids[m.TechniqueID] = true
		if m.Technique == "" || m.Tactic == "" || m.Reason == "" || m.Confidence == "" {
			t.Fatalf("incomplete mapping: %+v", m)
		}
		for _, e := range m.Evidence {
			if e.Kind == "" || e.Source == "" || e.Value == "" {
				t.Fatalf("incomplete evidence: %+v", e)
			}
			if strings.Contains(e.Value, "http://") || strings.Contains(e.Value, "evil.example") {
				t.Fatalf("evidence not defanged: %+v", e)
			}
		}
	}
	for _, want := range []string{"T1566", "T1656", "T1583.001", "T1204", "T1590"} {
		if !ids[want] {
			t.Errorf("missing technique %s: %v", want, ids)
		}
	}
}

func TestSubTechniques(t *testing.T) {
	r := (Engine{}).Build(sampleInput())
	if len(r.SubTechniques) == 0 {
		t.Fatal("no subtechniques mapped")
	}
	for _, s := range r.SubTechniques {
		if s.Parent == "" || s.Name == "" || s.Tactic == "" || s.Count == 0 {
			t.Fatalf("incomplete subtechnique: %+v", s)
		}
	}
}

func TestHeatmapTacticsCoverage(t *testing.T) {
	r := (Engine{}).Build(sampleInput())
	if len(r.Heatmap) == 0 || len(r.Tactics) == 0 || len(r.Techniques) == 0 {
		t.Fatalf("missing summaries: %d heatmap, %d tactics, %d techniques", len(r.Heatmap), len(r.Tactics), len(r.Techniques))
	}
	if r.Coverage.TotalTechniques == 0 || r.Coverage.MappedTechniques == 0 || r.Coverage.Percent <= 0 {
		t.Fatalf("bad coverage: %+v", r.Coverage)
	}
	for _, row := range r.Heatmap {
		if row.Count <= 0 || row.Technique == "" || row.Tactic == "" {
			t.Fatalf("incomplete heatmap row: %+v", row)
		}
	}
}

func TestCampaignAndInvestigationMapping(t *testing.T) {
	r := (Engine{}).Build(sampleInput())
	if len(r.CampaignMapping) == 0 || len(r.InvestigationMapping) == 0 {
		t.Fatal("campaign/investigation mappings missing")
	}
	for _, m := range r.CampaignMapping {
		if m.Scope != "C-1" || !strings.Contains(m.Reason, "campaign") {
			t.Fatalf("campaign mapping not scoped: %+v", m)
		}
	}
	for _, m := range r.InvestigationMapping {
		if m.Scope != "INV-1" {
			t.Fatalf("investigation mapping not scoped: %+v", m)
		}
	}
}

func TestSharedScoring(t *testing.T) {
	r := (Engine{}).Build(sampleInput())
	a := r.Assessment
	if a == nil || len(a.Factors) == 0 {
		t.Fatal("no shared scoring factors")
	}
	for _, f := range a.Factors {
		if f.IsCap() {
			continue
		}
		if !strings.HasPrefix(f.Code, "MITRE-") || f.Category != "MITRE" || f.Severity == "" || f.Confidence == "" || f.Explanation == "" {
			t.Fatalf("incomplete factor: %+v", f)
		}
	}
}

func TestDeterminismAndConcurrency(t *testing.T) {
	e := Engine{}
	first := e.Build(sampleInput())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := e.Build(sampleInput())
			if len(got.Mappings) != len(first.Mappings) {
				t.Error("nondeterministic mapping count")
			}
		}()
	}
	wg.Wait()
}

func TestEmptyInput(t *testing.T) {
	r := (Engine{}).Build(Input{})
	if len(r.Mappings) != 0 || len(r.Heatmap) != 0 {
		t.Fatal("empty input invented mappings")
	}
	if r.Assessment == nil {
		t.Fatal("assessment should still be emitted")
	}
	_ = scoring.Subject{}
}

func BenchmarkBuild(b *testing.B) {
	in := sampleInput()
	e := Engine{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Build(in)
	}
}
