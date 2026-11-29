// Package textsafe removes characters that are dangerous when attacker-
// controlled text (page titles, certificate names, RDAP fields, mail
// headers) is written to a terminal or a plain-text report: C0/C1 control
// characters (ANSI/OSC escape sequences, backspace, carriage-return line
// overwrites) and Unicode bidirectional / invisible format characters
// (Trojan Source style spoofing).
package textsafe

import (
	"html"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

func bad(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
		return true
	case r == utf8.RuneError:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f,
		r == 0x061c, r == 0x200b, r == 0x200c, r == 0x200d, r == 0x2060, r == 0xfeff:
		return true
	}
	return !unicode.IsPrint(r) && !unicode.IsSpace(r)
}

// Clean replaces every unsafe rune with U+FFFD-free space-less removal. A
// removed ESC leaves its printable tail ("[2J") visible, which is harmless.
func Clean(s string) string {
	if strings.IndexFunc(s, bad) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if bad(r) {
			return -1
		}
		return r
	}, s)
}

// Line is Clean plus newline/tab folding, for single-line fields.
func Line(s string) string {
	return strings.Join(strings.Fields(Clean(s)), " ")
}

// htmlTagRe matches HTML-like tags only: the character immediately after "<"
// must be a letter, "/" or "!". This keeps ordinary comparisons such as
// "score < 30" intact while removing anchors, scripts, divs and closing tags.
var htmlTagRe = regexp.MustCompile(`(?i)<\s*/?\s*[a-z][^>]*>`)

// TextHTML removes HTML markup from a string destined for a plain-text report.
// Untrusted fields may already contain decoded markup (a page title captured
// from HTML) or escaped markup ("&lt;a href=...&gt;"); both forms are handled.
// It is deliberately separate from Clean, which only removes control runes.
func TextHTML(s string) string {
	if !strings.ContainsAny(s, "<>&") {
		return s
	}
	// Decode a few rounds so nested entities ("&amp;lt;") cannot survive as a
	// tag after a single pass. Bounded to avoid unbounded work on hostile input.
	for i := 0; i < 4; i++ {
		next := html.UnescapeString(s)
		if next == s {
			break
		}
		s = next
	}
	return htmlTagRe.ReplaceAllString(s, "")
}

// Truncate shortens s to at most n bytes without splitting a UTF-8 rune.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// Writer filters everything written through it with Clean. Writes are
// buffered up to a rune boundary so multi-byte characters are never split.
type Writer struct {
	W    io.Writer
	rest []byte
}

func (w *Writer) Write(p []byte) (int, error) {
	b := append(w.rest, p...)
	w.rest = nil
	cut := len(b)
	for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
		if !utf8.RuneStart(b[len(b)-i]) {
			continue
		}
		if !utf8.FullRune(b[len(b)-i:]) {
			cut = len(b) - i
		}
		break
	}
	w.rest = append([]byte(nil), b[cut:]...)
	if _, err := io.WriteString(w.W, Clean(string(b[:cut]))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush writes any trailing partial rune (as nothing: it is invalid).
func (w *Writer) Flush() error { w.rest = nil; return nil }
