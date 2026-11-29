package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"osintmap/internal/model"
)

func TestSaveIsAtomicAndNeverOverwrites(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	snap := &model.Snapshot{Domain: "example.com"}
	at := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	e1, err := s.save("example.com", KindScan, at, snap)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := s.save("example.com", KindScan, at, snap) // same second: must get a new name
	if err != nil || e1.Path == e2.Path {
		t.Fatalf("overwrite risk: %v %s %s", err, e1.Path, e2.Path)
	}
	tmps, _ := filepath.Glob(filepath.Join(filepath.Dir(e1.Path), ".snap-*"))
	if len(tmps) != 0 {
		t.Fatalf("temp files left behind: %v", tmps)
	}
	for _, e := range []Entry{e1, e2} {
		if _, err := s.LoadScan(e); err != nil {
			t.Fatal(err)
		}
		// BUG-024: snapshots are private to the user (was 0644)
		if fi, _ := os.Stat(e.Path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
}
