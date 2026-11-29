package coverage

import (
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
)

var p11now = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func coverageSnapshot() *model.Snapshot {
	return &model.Snapshot{
		Domain: "example.com", StartedAt: p11now, FinishedAt: p11now.Add(time.Minute),
		Sources: []model.SourceResult{
			{Name: "crtsh", Count: 4, Evidence: []string{"E0001"}},
			{Name: "certspotter", Error: "HTTP 503"},
			{Name: "otx", Count: 2},
		},
		Assets: []model.Asset{
			{Name: "example.com", Type: "apex", DNS: model.DNSRecords{Status: "ok", A: []string{"1.2.3.4"}},
				CT: &model.CTSummary{CertCount: 2}, Evidence: []string{"E0001"}},
			{Name: "www.example.com", Type: "subdomain", DNS: model.DNSRecords{Status: "ok", A: []string{"1.2.3.4"}}},
		},
		Apex: model.Apex{RDAP: &model.RDAP{Registrar: "Example Registrar"}},
		Evidence: []model.Evidence{
			{ID: "E0001", Source: "dns", FetchedAt: p11now, SHA256: "abc"},
			{ID: "E0002", Source: "rdap", FetchedAt: p11now, SHA256: "def"},
		},
	}
}

func TestPhase11CapabilitiesAndStatuses(t *testing.T) {
	cov := Build(Input{Snapshot: coverageSnapshot(), RelationshipCount: 5, PathCount: 3,
		HistoricalScans: 2, Now: func() time.Time { return p11now }})
	byID := map[string]Capability{}
	for _, cap := range cov.Capabilities {
		byID[cap.ID] = cap
	}
	for _, id := range []string{"dns", "subdomains", "certificates", "rdap", "ipintel", "asn",
		"email", "url", "brand", "relationships", "paths", "historical", "evidence",
		"source-reliability", "cases", "prioritization", "reproducibility", "coverage"} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("missing capability %s", id)
		}
	}
	if byID["dns"].Status != StatusCollected || byID["rdap"].Status != StatusCollected {
		t.Fatal("DNS/RDAP should be collected")
	}
	if byID["email"].Status != StatusNotApplicable || byID["cases"].Status != StatusNotApplicable {
		t.Fatal("workspace capabilities should be not-applicable")
	}
	if byID["ipintel"].Status != StatusNotCollected {
		t.Fatal("IP intel not collected in a domain scan")
	}
	if byID["relationships"].Status != StatusCollected || byID["paths"].Status != StatusCollected {
		t.Fatal("relationship/path capabilities not recognized")
	}
}

func TestPhase11GapsAreExplained(t *testing.T) {
	cov := Build(Input{Snapshot: coverageSnapshot(), Now: func() time.Time { return p11now }})
	if len(cov.Gaps) == 0 {
		t.Fatal("expected gaps")
	}
	for _, g := range cov.Gaps {
		if g.What == "" || g.Why == "" || g.Source == "" || g.PassiveAction == "" || g.ID == "" {
			t.Fatalf("incomplete gap: %+v", g)
		}
	}
	// Not-collected must not be phrased as a negative finding.
	for _, n := range cov.Notes {
		if !strings.Contains(n, "does not mean absent") && !strings.Contains(n, "denominator") {
			t.Fatalf("missing caveat note: %s", n)
		}
	}
}

func TestPhase11FailureAwareStatuses(t *testing.T) {
	s := coverageSnapshot()
	s.Sources = []model.SourceResult{{Name: "crtsh", Error: "HTTP 503"}, {Name: "otx", Error: "timeout"}}
	s.Apex.RDAPError = "connection refused"
	s.Apex.RDAP = nil
	cov := Build(Input{Snapshot: s, Now: func() time.Time { return p11now }})
	byID := map[string]Capability{}
	for _, cap := range cov.Capabilities {
		byID[cap.ID] = cap
	}
	if byID["subdomains"].Status != StatusProviderUnavailable {
		t.Fatalf("all providers failed should be provider-unavailable: %s", byID["subdomains"].Status)
	}
	if byID["rdap"].Status != StatusFailed || !byID["rdap"].Temporary {
		t.Fatalf("RDAP failure should be temporary: %+v", byID["rdap"])
	}
	if !strings.Contains(byID["rdap"].Explanation, "does not mean") {
		t.Fatal("failure explanation must avoid a false negative")
	}
}

func TestPhase11MetricsAndDeterminism(t *testing.T) {
	cov := Build(Input{Snapshot: coverageSnapshot(), HistoricalScans: 2,
		Now: func() time.Time { return p11now }})
	if len(cov.Metrics) != 5 {
		t.Fatalf("expected 5 metrics, got %d", len(cov.Metrics))
	}
	for _, m := range cov.Metrics {
		if m.Denominator == "" || m.Method == "" || m.Total <= 0 || m.Value < 0 || m.Value > 1 {
			t.Fatalf("opaque metric: %+v", m)
		}
	}
	second := Build(Input{Snapshot: coverageSnapshot(), HistoricalScans: 2,
		Now: func() time.Time { return p11now }})
	text1, text2 := RenderTXT(cov), RenderTXT(second)
	if text1 != text2 {
		t.Fatal("coverage output not deterministic")
	}
	for _, section := range []string{"CAPABILITIES", "BLIND SPOTS", "METRICS", "denominator", "NOTES"} {
		if !strings.Contains(text1, section) {
			t.Fatalf("missing section %s", section)
		}
	}
}

func TestPhase11NoSnapshotAndEmpty(t *testing.T) {
	cov := Build(Input{Domain: "example.org", Now: func() time.Time { return p11now }})
	if cov.Target != "example.org" || len(cov.Capabilities) == 0 {
		t.Fatal("empty coverage failed")
	}
	for _, m := range cov.Metrics {
		if m.Total == 0 && m.Value != 0 {
			t.Fatalf("zero denominator should produce 0: %+v", m)
		}
	}
	if RenderTXT(cov) == "" {
		t.Fatal("empty render")
	}
}

func TestPhase11LargeAndPartialEvidence(t *testing.T) {
	s := coverageSnapshot()
	for i := 0; i < 2000; i++ {
		s.Evidence = append(s.Evidence, model.Evidence{ID: "E" + itoa(i+10)})
	}
	cov := Build(Input{Snapshot: s, Now: func() time.Time { return p11now }})
	byID := map[string]Capability{}
	for _, cap := range cov.Capabilities {
		byID[cap.ID] = cap
	}
	if byID["evidence"].Status != StatusPartial {
		t.Fatalf("incomplete evidence should be partial: %s", byID["evidence"].Status)
	}
	if len(cov.Capabilities) != 18 {
		t.Fatalf("unexpected capability count %d", len(cov.Capabilities))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
