package textsafe

import (
	"bytes"
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	in := "ok\x1b]0;pwned\x07\x1b[2J\rA\u202eevil\u200b é 日本\tx\ny"
	got := Clean(in)
	for _, r := range got {
		if r == 0x1b || r == 7 || r == '\r' || r == 0x202e || r == 0x200b {
			t.Fatalf("unsafe rune %q survived: %q", r, got)
		}
	}
	if !strings.Contains(got, "é 日本\tx\ny") {
		t.Fatalf("legitimate text damaged: %q", got)
	}
}

func TestWriterSplitRune(t *testing.T) {
	var out bytes.Buffer
	w := &Writer{W: &out}
	b := []byte("日本\x1b[31m")
	for i := range b { // one byte at a time
		w.Write(b[i : i+1])
	}
	if out.String() != "日本[31m" {
		t.Fatalf("got %q", out.String())
	}
}

func TestTruncateRune(t *testing.T) {
	s := strings.Repeat("日", 50)
	if r := Truncate(s, 100); !strings.HasSuffix(r, "…") || strings.ContainsRune(r, 0xfffd) {
		t.Fatalf("bad truncate %q", r)
	}
}
