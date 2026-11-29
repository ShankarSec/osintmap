package priority

import (
	"testing"
	"time"
)

func BenchmarkPhase9Evaluate(b *testing.B) {
	items := []Item{item("a"), item("b"), item("c")}
	o := Options{Now: func() time.Time { return p9now }}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Evaluate(items, o)
	}
}

func BenchmarkPhase9Recommend(b *testing.B) {
	items := []Item{item("a"), item("b"), item("c")}
	scores := Evaluate(items, Options{Now: func() time.Time { return p9now }})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Recommend(scores, items, p9now)
	}
}
