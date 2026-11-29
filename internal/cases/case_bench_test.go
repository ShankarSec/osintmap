package cases

import (
	"path/filepath"
	"testing"
	"time"
)

func BenchmarkPhase8Hash(b *testing.B) {
	c, _ := NewCase("bench", "description", p8now)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.Hash()
	}
}

func BenchmarkPhase8CreateLoad(b *testing.B) {
	s := Store{Dir: filepath.Join(b.TempDir(), "cases")}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, _ := NewCase("bench", "", p8now.Add(time.Duration(i)*time.Second))
		created, err := s.Create(c)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := s.Open(created.ID); err != nil {
			b.Fatal(err)
		}
	}
}
