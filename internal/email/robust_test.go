package email

import (
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Malformed or hostile messages must never crash the analyser (spec: email audit).
func TestMutatedMessagesNeverPanic(t *testing.T) {
	files, _ := filepath.Glob("../../testdata/emails/*.eml")
	if len(files) == 0 {
		t.Skip("no fixtures")
	}
	rng := rand.New(rand.NewSource(1)) // deterministic
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 60; i++ {
			b := append([]byte(nil), raw...)
			for k := 0; k < 1+rng.Intn(8); k++ {
				switch rng.Intn(3) {
				case 0:
					b[rng.Intn(len(b))] = byte(rng.Intn(256))
				case 1:
					at := rng.Intn(len(b))
					b = append(b[:at], b[at+rng.Intn(len(b)-at):]...)
				case 2:
					at := rng.Intn(len(b))
					b = append(b[:at], append([]byte("\r\n--"+strings.Repeat("x", rng.Intn(50))), b[at:]...)...)
				}
				if len(b) == 0 {
					b = []byte("x")
				}
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("panic on %s mutation %d: %v", filepath.Base(f), i, r)
					}
				}()
				AnalyzeBytes(context.Background(), b, "m.eml", Options{})
			}()
		}
	}
}

// A deeply nested multipart must be rejected or bounded, not recurse forever.
func TestDeepMultipartBounded(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("From: a@example.test\r\nTo: b@example.test\r\nSubject: x\r\nMIME-Version: 1.0\r\n")
	for i := 0; i < 500; i++ {
		sb.WriteString("Content-Type: multipart/mixed; boundary=b" + string(rune('a'+i%26)) + "\r\n\r\n--b" + string(rune('a'+i%26)) + "\r\n")
	}
	sb.WriteString("Content-Type: text/plain\r\n\r\nhi\r\n")
	AnalyzeBytes(context.Background(), []byte(sb.String()), "deep.eml", Options{})
}
