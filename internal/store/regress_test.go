package store

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"osintmap/internal/model"
)

// BUG-092: concurrent UpdateScan calls must not share a temp file or leave one behind.
func TestUpdateScanConcurrent(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	e, err := s.SaveScan(&model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.UpdateScan(e, &model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com", StartedAt: time.Now()}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if _, err := s.LoadScan(e); err != nil {
		t.Fatal(err)
	}
	tmps, _ := filepath.Glob(filepath.Join(filepath.Dir(e.Path), "*.tmp"))
	if len(tmps) != 0 {
		t.Fatalf("temp files left: %v", tmps)
	}
	if fi, _ := os.Stat(e.Path); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("mode %v", fi.Mode())
	}
}

// BUG-062/063/064 (original report unavailable): finding titles must survive a
// save/load round trip and keys must not depend on the positional F-number.
func TestFindingTitlesRoundTrip(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	f := model.Finding{ID: "F001", Severity: "high", Category: "takeover", Asset: "a.example.com", Title: "Possible subdomain takeover (Heroku)"}
	e, err := s.SaveScan(&model.Snapshot{Version: model.SnapshotVersion, Domain: "example.com", StartedAt: time.Now(), Findings: []model.Finding{f}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadScan(e)
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Title != f.Title {
		t.Fatalf("title lost: %+v %v", got, err)
	}
	g := f
	g.ID = "F009"
	if f.Key() != g.Key() {
		t.Fatal("Key must be independent of ID")
	}
}
