package repro

import "testing"

func BenchmarkPhase10Build(b *testing.B) {
	snap := sampleSnapshot()
	o := testOptions()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = Build(snap, o)
	}
}

func BenchmarkPhase10Verify(b *testing.B) {
	snap := sampleSnapshot()
	m, _ := Build(snap, testOptions())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Verify(m, m.EvidenceRefs, testOptions().Config)
	}
}

func BenchmarkPhase10Compare(b *testing.B) {
	snap := sampleSnapshot()
	m, _ := Build(snap, testOptions())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Compare(m, m, snap.Findings, snap.Findings)
	}
}
