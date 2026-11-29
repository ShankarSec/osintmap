package coverage

import (
	"testing"
	"time"
)

func BenchmarkPhase11Build(b *testing.B) {
	in := Input{Snapshot: coverageSnapshot(), Now: func() time.Time { return p11now },
		RelationshipCount: 20, PathCount: 40, HistoricalScans: 3}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Build(in)
	}
}

func BenchmarkPhase11Render(b *testing.B) {
	cov := Build(Input{Snapshot: coverageSnapshot(), Now: func() time.Time { return p11now }})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RenderTXT(cov)
	}
}
