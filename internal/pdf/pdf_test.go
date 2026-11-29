package pdf

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestPaginationAndStructure(t *testing.T) {
	d := New("T (test)", "osintmap · test")
	d.Heading("Report", 20)
	d.Subtitle("sub")
	d.ScoreBox("Domain risk", 72, "high")
	d.Section("Findings")
	var rows [][]string
	for i := 0; i < 200; i++ {
		rows = append(rows, []string{Cell("high", "HIGH"), fmt.Sprintf("host%d.example[.]com", i), strings.Repeat("long text ", 12)})
	}
	d.Table([]Col{{"Sev", 1, false}, {"Asset", 3, true}, {"Detail", 6, false}}, rows)
	d.Code(strings.Repeat("a", 300)) // unbreakable token must wrap, not overflow
	b := d.Bytes()
	if !bytes.HasPrefix(b, []byte("%PDF-1.4")) || !bytes.HasSuffix(b, []byte("%%EOF\n")) {
		t.Fatal("bad framing")
	}
	if n := bytes.Count(b, []byte("/Type /Page ")); n < 5 {
		t.Fatalf("expected several pages, got %d", n)
	}
	// xref offsets must point at "N 0 obj"
	i := bytes.LastIndex(b, []byte("startxref\n"))
	var xo int
	fmt.Sscanf(string(b[i+10:]), "%d", &xo)
	if !bytes.HasPrefix(b[xo:], []byte("xref\n")) {
		t.Fatal("startxref does not point at xref")
	}
	lines := strings.Split(string(b[xo:]), "\n")
	var off int
	fmt.Sscanf(lines[3], "%d", &off) // first real object
	if !bytes.HasPrefix(b[off:], []byte("1 0 obj")) {
		t.Fatalf("xref entry wrong: %q", b[off:off+10])
	}
}

func TestDeterministicAndEscaping(t *testing.T) {
	mk := func() []byte {
		d := New("x", "f")
		d.Para("paren ) ( backslash \\ unicode ☃ ünï")
		return d.Bytes()
	}
	if !bytes.Equal(mk(), mk()) {
		t.Fatal("not deterministic")
	}
}

func TestWrapNeverExceedsWidth(t *testing.T) {
	for _, s := range []string{strings.Repeat("W", 500), "hxxps[:]//evil[.]example/" + strings.Repeat("a1", 200), "a b c d e f g h"} {
		for _, l := range wrap(Regular, 9, s, 200) {
			if TextWidth(Regular, 9, l) > 200.5 {
				t.Fatalf("line too wide (%.1f): %q", TextWidth(Regular, 9, l), l)
			}
		}
	}
}
