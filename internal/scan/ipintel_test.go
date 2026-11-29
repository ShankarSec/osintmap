package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"osintmap/internal/config"
	"osintmap/internal/model"
)

// Opt-in enrichment must stay local when no HTTP client is supplied, and must
// never turn a shared prefix/ASN into an ownership or maliciousness claim.
func TestIPIntelFindingsLocalOnly(t *testing.T) {
	snap := &model.Snapshot{Domain: "example.com", Assets: []model.Asset{
		{Name: "example.com", DNS: model.DNSRecords{A: []string{"1.1.1.1", "10.0.0.1"}}},
		{Name: "www.example.com", DNS: model.DNSRecords{A: []string{"1.1.1.1", "8.8.8.8"}}},
	}}
	got := ipIntelFindings(context.Background(), snap, config.Default(), time.Second, nil, nil,
		time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC))
	if len(got) != 2 { // one finding per unique *public* IP
		t.Fatalf("findings: %d (%+v)", len(got), got)
	}
	for _, f := range got {
		if f.Category != "ipintel" || f.Confidence != "high" || f.Severity != model.SevInfo {
			t.Errorf("unexpected finding: %+v", f)
		}
		if !strings.Contains(f.Detail, "no ownership is inferred") {
			t.Errorf("limitation missing: %s", f.Detail)
		}
		if !strings.Contains(f.Recommendation, "weak evidence") {
			t.Errorf("weak-evidence caveat missing: %s", f.Recommendation)
		}
	}
}
