package evidence

import (
	"testing"

	"osintmap/internal/model"
)

func TestItemsKeepNumericOrderPast9999(t *testing.T) {
	l := NewLog()
	for i := 0; i < 10005; i++ {
		l.Add(model.Evidence{Kind: "x"})
	}
	items := l.Items()
	for i, e := range items {
		if want := i + 1; e.ID != formatID(want) {
			t.Fatalf("position %d has %s", i, e.ID)
		}
	}
}

func formatID(n int) string { return "E" + pad(n) }
func pad(n int) string {
	s := ""
	for d := n; d > 0; d /= 10 {
		s = string(rune('0'+d%10)) + s
	}
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}
