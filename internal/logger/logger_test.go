package logger

import (
	"bytes"
	"strings"
	"testing"
)

func TestLevels(t *testing.T) {
	cases := []struct {
		lvl                           Level
		info, verbose, result, detail bool
	}{
		{Quiet, false, false, true, false},
		{Normal, true, false, true, true},
		{Verbose, true, true, true, true},
	}
	for _, c := range cases {
		var o, e bytes.Buffer
		l := NewWriter(c.lvl, &o, &e)
		l.Infof("info")
		l.Verbosef("verbose")
		l.Resultf("result")
		l.Detailf("detail")
		l.Errorf("error")
		if strings.Contains(e.String(), "info") != c.info || strings.Contains(e.String(), "verbose") != c.verbose ||
			strings.Contains(o.String(), "result") != c.result || strings.Contains(o.String(), "detail") != c.detail ||
			!strings.Contains(e.String(), "error") {
			t.Errorf("level %d: out=%q err=%q", c.lvl, o.String(), e.String())
		}
	}
}

func TestLoggerStripsHostileControlSequences(t *testing.T) {
	var out, errb bytes.Buffer
	l := NewWriter(Normal, &out, &errb)
	l.Infof("title: %s", "x\x1b]0;pwned\x07\x1b[2J\rovr\u202e")
	s := out.String() + errb.String()
	for _, r := range s {
		if r == 0x1b || r == 7 || r == '\r' || r == 0x202e {
			t.Fatalf("control rune %q leaked: %q", r, s)
		}
	}
}

func TestSafeLineKeepsOwnColours(t *testing.T) {
	in := paint(true, "31", "red") + " x\x1b[2J"
	got := safeLine(in)
	if got != "\x1b[31mred\x1b[0m x[2J" {
		t.Fatalf("%q", got)
	}
}
