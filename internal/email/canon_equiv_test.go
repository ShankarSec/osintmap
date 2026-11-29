package email

import (
	"bytes"
	"math/rand"
	"testing"
)

// reference is the original slice-based implementation, kept verbatim as the oracle.
func canonBodyRef(body []byte, relaxed bool) []byte {
	b := bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	b = bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
	if relaxed {
		lines := bytes.Split(b, []byte("\r\n"))
		for i, l := range lines {
			l = bytes.TrimRight(l, " \t")
			var out []byte
			inWS := false
			for _, c := range l {
				if c == ' ' || c == '\t' {
					if !inWS {
						out = append(out, ' ')
					}
					inWS = true
				} else {
					out = append(out, c)
					inWS = false
				}
			}
			lines[i] = out
		}
		b = bytes.Join(lines, []byte("\r\n"))
	}
	b = bytes.TrimRight(b, "\r\n")
	if len(b) == 0 {
		if relaxed {
			return nil
		}
		return []byte("\r\n")
	}
	return append(b, '\r', '\n')
}

func TestCanonBodyStreamingEquivalence(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	alpha := []byte("ab \t.")
	for i := 0; i < 200000; i++ {
		// well-formed input: lines of text/whitespace joined by LF or CRLF, so lone
		// CRs (which RFC 6376 treats as data, unlike the old code) are excluded
		var in []byte
		for l := r.Intn(8); l > 0; l-- {
			for j := r.Intn(6); j > 0; j-- {
				in = append(in, alpha[r.Intn(len(alpha))])
			}
			if r.Intn(2) == 0 {
				in = append(in, '\n')
			} else {
				in = append(in, '\r', '\n')
			}
		}
		if r.Intn(3) == 0 { // unterminated last line
			in = append(in, "x \t"[:r.Intn(4)]...)
		}
		for _, rel := range []bool{false, true} {
			want := canonBodyRef(in, rel)
			got := canonBody(in, rel)
			if !bytes.Equal(want, got) {
				t.Fatalf("relaxed=%v in=%q want=%q got=%q", rel, in, want, got)
			}
			if n := canonBodyTo(nil, in, rel, -1); n != int64(len(want)) {
				t.Fatalf("length mismatch relaxed=%v in=%q want=%d got=%d", rel, in, len(want), n)
			}
		}
	}
}
