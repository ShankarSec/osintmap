// Package logger provides the three output levels used by every command:
// quiet (one-line result + errors), normal, and verbose (live detail).
package logger

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"

	"osintmap/internal/textsafe"
)

type Level int

const (
	Quiet Level = iota
	Normal
	Verbose
)

type Logger struct {
	mu       sync.Mutex
	level    Level
	out, err io.Writer
	colorOut bool
	colorErr bool
}

// New returns a logger writing results to out and progress to errw.
// Colour is used only when the writer is a real terminal.
func New(level Level, out, errw io.Writer) *Logger {
	l := &Logger{level: level, out: out, err: errw}
	if f, ok := out.(*os.File); ok {
		l.colorOut = isTerminal(f)
	}
	if f, ok := errw.(*os.File); ok {
		l.colorErr = isTerminal(f)
	}
	return l
}

// NewWriter is used by tests to capture output (no colour).
func NewWriter(level Level, out, err io.Writer) *Logger {
	return &Logger{level: level, out: out, err: err}
}

func (l *Logger) Level() Level { return l.level }

func paint(on bool, code, s string) string {
	if !on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// sgr matches the colour sequences paint() itself produces. Everything else
// that looks like control data in a message (hostile page titles, error
// strings quoting a remote Location header) is removed before printing.
var sgr = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func safeLine(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range sgr.FindAllStringIndex(s, -1) {
		b.WriteString(textsafe.Clean(s[last:m[0]]))
		b.WriteString(s[m[0]:m[1]])
		last = m[1]
	}
	b.WriteString(textsafe.Clean(s[last:]))
	return b.String()
}

func (l *Logger) write(w io.Writer, s string) {
	s = safeLine(s)
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(w, s)
}

// Infof prints progress (normal and verbose).
func (l *Logger) Infof(format string, a ...any) {
	if l.level >= Normal {
		l.write(l.err, paint(l.colorErr, "36", "[*]")+" "+fmt.Sprintf(format, a...))
	}
}

// Warnf prints a warning (normal and verbose).
func (l *Logger) Warnf(format string, a ...any) {
	if l.level >= Normal {
		l.write(l.err, paint(l.colorErr, "33", "[!]")+" "+fmt.Sprintf(format, a...))
	}
}

// Errorf always prints.
func (l *Logger) Errorf(format string, a ...any) {
	l.write(l.err, paint(l.colorErr, "31", "[-]")+" "+fmt.Sprintf(format, a...))
}

// Verbosef prints only in verbose mode.
func (l *Logger) Verbosef(format string, a ...any) {
	if l.level >= Verbose {
		l.write(l.err, paint(l.colorErr, "90", "    > "+fmt.Sprintf(format, a...)))
	}
}

// Resultf prints the headline result on stdout. Shown at every level.
func (l *Logger) Resultf(format string, a ...any) {
	l.write(l.out, paint(l.colorOut, "32", "[+]")+" "+fmt.Sprintf(format, a...))
}

// Detailf prints additional result lines on stdout (not in quiet mode).
func (l *Logger) Detailf(format string, a ...any) {
	if l.level >= Normal {
		l.write(l.out, "    "+fmt.Sprintf(format, a...))
	}
}

func isTerminal(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	return enableANSI()
}
