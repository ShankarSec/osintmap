package registry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUUIDForFingerprintIsStableAndDistinct(t *testing.T) {
	a := UUIDForFingerprint("abc123")
	if a != UUIDForFingerprint("abc123") {
		t.Fatal("same fingerprint must yield the same UUID")
	}
	if a == UUIDForFingerprint("abc124") {
		t.Fatal("different fingerprints must yield different UUIDs")
	}
	if len(a) != 36 || strings.Count(a, "-") != 4 {
		t.Fatalf("not a UUID: %q", a)
	}
}

func TestEnsureDeduplicatesAndToleratesMalformedLines(t *testing.T) {
	dir := t.TempDir()
	path := IndexPath(dir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := []Input{{Fingerprint: "fp-1", Target: "example.test", Timestamp: "2026-11-29T00:00:00Z"}}
	n, err := Ensure(dir, in)
	if err != nil || n != 1 {
		t.Fatalf("first Ensure: n=%d err=%v", n, err)
	}
	n, err = Ensure(dir, in)
	if err != nil || n != 0 {
		t.Fatalf("second Ensure must be a no-op: n=%d err=%v", n, err)
	}
	recs, err := Load(dir)
	if err != nil || len(recs) != 1 {
		t.Fatalf("Load: %d records, err=%v", len(recs), err)
	}
	if recs[0].UUID != UUIDForFingerprint("fp-1") {
		t.Fatalf("unexpected UUID %q", recs[0].UUID)
	}
}

func TestMissingIndexIsEmptyHistory(t *testing.T) {
	recs, err := Load(t.TempDir())
	if err != nil || len(recs) != 0 {
		t.Fatalf("missing index should be empty, got %d %v", len(recs), err)
	}
}
