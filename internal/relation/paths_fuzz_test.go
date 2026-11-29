package relation

import (
	"strings"
	"testing"
	"time"
)

// FuzzExplore feeds arbitrary graph edges into bounded path exploration.
func FuzzExplore(f *testing.F) {
	f.Add("domain:a.com|host:b.com", "host:b.com|ip:1.2.3.4", 4)
	f.Add("a|a", "", 2)
	f.Add("a|b;b|c;c|a", "", 1)
	f.Fuzz(func(t *testing.T, edgesA, edgesB string, hops int) {
		if len(edgesA)+len(edgesB) > 4096 {
			return
		}
		if hops < 0 || hops > 12 {
			return
		}
		var rels []Relationship
		for _, spec := range []string{edgesA, edgesB} {
			for _, pair := range strings.Split(spec, ";") {
				parts := strings.Split(pair, "|")
				if len(parts) != 2 {
					continue
				}
				rels = append(rels, Relationship{ID: "R" + pair, SourceEntity: parts[0],
					DestEntity: parts[1], Confidence: "low", Timestamp: p6now,
					Explanation: "fuzz"})
			}
		}
		exp := Explore(rels, ExploreOptions{Start: "domain:a.com", MaxHops: hops, MaxPaths: 50})
		if len(exp.Paths) > 50 {
			t.Fatal("path limit exceeded")
		}
		for _, p := range exp.Paths {
			if len(p.Entities) != len(p.Relationships)+1 {
				t.Fatal("malformed path")
			}
			_ = RankPaths([]Path{p}, RankOptions{Now: func() time.Time { return p6now }})
		}
	})
}
