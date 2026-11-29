package relation

import (
	"fmt"
	"testing"
	"time"
)

func benchRels(n int) []Relationship {
	out := make([]Relationship, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, rel(fmt.Sprintf("R%03d", i+1), "domain:a.com",
			fmt.Sprintf("host:h%03d.com", i), "subdomain", "high", true,
			[]string{"E1"}, []string{"dns"}, p6now))
	}
	return out
}

func BenchmarkPhase6Explore(b *testing.B) {
	rels := benchRels(300)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Explore(rels, ExploreOptions{Start: "domain:a.com", MaxPaths: 100})
	}
}

func BenchmarkPhase6RankPaths(b *testing.B) {
	rels := benchRels(100)
	exp := Explore(rels, ExploreOptions{Start: "domain:a.com", MaxPaths: 100})
	opts := RankOptions{EvidenceQuality: map[string]float64{"E1": 1},
		SourceReliability: map[string]float64{"dns": 1},
		Now:               func() time.Time { return p6now }}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RankPaths(exp.Paths, opts)
	}
}
