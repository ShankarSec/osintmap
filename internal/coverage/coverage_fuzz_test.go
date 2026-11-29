package coverage

import (
	"strings"
	"testing"
	"time"

	"osintmap/internal/model"
)

// FuzzCoverage exercises status derivation and metric calculation over
// arbitrary snapshot-like inputs. Percentages must stay in [0,1] and no gap
// may be left unexplained.
func FuzzCoverage(f *testing.F) {
	f.Add("example.com", 3, 2, 1, 4)
	f.Add("", 0, 0, 0, 0)
	f.Fuzz(func(t *testing.T, domain string, rels, paths, hist, assets int) {
		if len(domain) > 253 || rels < 0 || paths < 0 || hist < 0 || assets < 0 ||
			rels > 1000 || paths > 1000 || hist > 1000 || assets > 1000 {
			return
		}
		s := &model.Snapshot{Domain: domain, StartedAt: p11now,
			Sources:  []model.SourceResult{{Name: "dns", Count: assets}},
			Evidence: []model.Evidence{{ID: "E1", Source: "dns", SHA256: "x", FetchedAt: p11now}}}
		for i := 0; i < assets; i++ {
			s.Assets = append(s.Assets, model.Asset{Name: "h" + itoa(i) + ".example.com",
				DNS: model.DNSRecords{Status: "ok"}})
		}
		cov := Build(Input{Snapshot: s, Domain: domain, Now: func() time.Time { return p11now },
			RelationshipCount: rels, PathCount: paths, HistoricalScans: hist})
		for _, m := range cov.Metrics {
			if m.Value < 0 || m.Value > 1 || m.Denominator == "" {
				t.Fatalf("bad metric: %+v", m)
			}
		}
		for _, g := range cov.Gaps {
			if strings.TrimSpace(g.Why) == "" || strings.TrimSpace(g.PassiveAction) == "" {
				t.Fatal("unexplained gap")
			}
		}
		_ = RenderTXT(cov)
	})
}
