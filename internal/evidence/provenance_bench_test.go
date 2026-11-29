package evidence

import (
	"testing"
	"time"

	"osintmap/internal/model"
)

func benchRecords(n int) []Provenance {
	out := make([]Provenance, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, FromEvidence(model.Evidence{ID: "E" + itoa(i+1), Kind: "dns",
			Source: "resolver", Target: "example.com A/AAAA/CNAME", FetchedAt: pbase,
			Status: "ok", SHA256: HashString(itoa(i))}))
	}
	return out
}

func BenchmarkPhase5Hash(b *testing.B) {
	p := benchRecords(1)[0]
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.ComputeHash()
	}
}

func BenchmarkPhase5FromEvidence(b *testing.B) {
	e := model.Evidence{ID: "E0001", Kind: "dns", Source: "resolver",
		Target: "example.com A/AAAA/CNAME", FetchedAt: pbase, Status: "ok", SHA256: "abc"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = FromEvidence(e)
	}
}

func BenchmarkPhase5ManifestVerify(b *testing.B) {
	items := benchRecords(500)
	m := BuildManifest(items, pbase)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Verify(items)
	}
}

func BenchmarkPhase5LineageBuild(b *testing.B) {
	items := benchRecords(500)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = BuildLineage(items)
	}
}

func BenchmarkPhase5Quality(b *testing.B) {
	items := benchRecords(100)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = EvaluateQuality(items, items[0], time.Now().UTC())
	}
}
