package store

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"osintmap/internal/model"
)

func TestSaveListLoad(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	var ids []string
	for i := 0; i < 3; i++ {
		e, err := s.SaveScan(&model.Snapshot{Domain: "example.com", StartedAt: t0.Add(time.Duration(i) * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.ID)
	}
	// same second again must not overwrite
	e, err := s.SaveScan(&model.Snapshot{Domain: "example.com", StartedAt: t0})
	if err != nil || e.ID == ids[0] {
		t.Fatalf("collision handling: %v %s", err, e.ID)
	}
	list, _ := s.List("example.com", KindScan)
	if len(list) != 4 {
		t.Fatalf("list=%d", len(list))
	}
	latest, err := Find(list, "")
	if err != nil || latest.ID != ids[2] {
		t.Fatalf("latest: %v %v", latest, err)
	}
	prev, ok := Previous(list, latest)
	if !ok || prev.ID != ids[1] {
		t.Fatalf("prev: %v", prev)
	}
	if got, err := Find(list, "20261102T110000"); err != nil || got.ID != ids[1] {
		t.Fatalf("prefix find: %v %v", got, err)
	}
	if _, err := Find(list, "2026"); err == nil {
		t.Fatal("ambiguous prefix should error")
	}
	snap, err := s.LoadScan(latest)
	if err != nil || snap.Domain != "example.com" {
		t.Fatalf("load: %v", err)
	}
	if l, _ := s.List("other.org", KindScan); len(l) != 0 {
		t.Fatal("other domain should be empty")
	}
	if _, err := s.SaveLookalike(&model.LookalikeScan{Domain: "example.com", StartedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.List("example.com", KindLookalike); len(l) != 1 {
		t.Fatal("lookalike kind list")
	}
}

func TestMigrateLegacyV1(t *testing.T) {
	dir := t.TempDir()
	s := Store{Dir: dir}
	// a Stage 1-5 file: version 1, no leaks/risk
	legacy := `{"version":1,"tool":"osintmap 0.5.0","domain":"example.com","started_at":"2026-01-01T00:00:00Z","finished_at":"2026-01-01T00:01:00Z","options":{},"sources":[],"apex":{"wildcard":false},"assets":[{"name":"example.com","type":"apex","sources":[],"alive":true,"dns":{"status":"ok","a":["203.0.113.1"]}}],"findings":[],"evidence":[]}`
	p := filepath.Join(dir, "snapshots", "example.com", "scan_20260101T000000Z.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := s.Migrate()
	if err != nil || rep.From != 0 || rep.To != CurrentSchema || rep.Upgraded != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := os.Stat(filepath.Join(rep.Backup, "snapshots", "example.com", "scan_20260101T000000Z.json")); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	es, _ := s.List("example.com", KindScan)
	snap, err := s.LoadScan(es[0])
	if err != nil || snap.Version != model.SnapshotVersion || snap.Assets[0].DNS.A[0] != "203.0.113.1" {
		t.Fatalf("data lost: %+v %v", snap, err)
	}
	// idempotent
	rep2, err := s.Migrate()
	if err != nil || rep2.Upgraded != 0 || rep2.From != CurrentSchema {
		t.Fatalf("%+v %v", rep2, err)
	}
}

func TestMigrateRefusesNewer(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, SchemaFile), []byte(`{"schema_version":99}`), 0o644)
	if _, err := (Store{Dir: dir}).Migrate(); err == nil {
		t.Fatal("expected refusal")
	}
}

func TestMigrateFreshDir(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "new")}
	if _, err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Dir); !os.IsNotExist(err) {
		t.Fatal("Migrate must not create the data directory by itself")
	}
	if _, err := s.SaveScan(&model.Snapshot{Domain: "example.com", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.SchemaVersion(); v != CurrentSchema {
		t.Fatal(v)
	}
}

func TestConcurrentSavesNeverCollide(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	ids := make(chan string, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e, err := s.SaveScan(&model.Snapshot{Domain: "example.com", StartedAt: t0})
			if err != nil {
				t.Error(err)
				return
			}
			ids <- e.ID
		}()
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		if seen[id] {
			t.Fatalf("duplicate id %s", id)
		}
		seen[id] = true
	}
	if len(seen) != 16 {
		t.Fatalf("got %d", len(seen))
	}
}
