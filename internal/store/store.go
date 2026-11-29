// Package store keeps scan snapshots on disk (plain JSON, no database
// needed) so scans can be compared over time.
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"osintmap/internal/fsutil"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"osintmap/internal/domain"
	"osintmap/internal/model"
)

const (
	KindScan      = "scan"
	KindLookalike = "lookalike"
	idLayout      = "20060102T150405Z"
)

// updateMu serialises atomic replacements: on Windows os.Rename cannot replace
// a file that is still held by another handle, so overlapping updates must not
// race each other.
var updateMu sync.Mutex

type Store struct{ Dir string }

type Entry struct {
	ID     string
	Kind   string
	Domain string
	Path   string
	Time   time.Time
}

func (s Store) domainDir(domain string) string {
	return filepath.Join(s.Dir, "snapshots", filepath.FromSlash(sanitize(domain)))
}

func sanitize(d string) string { return domain.SafeDirName(d) }

// writeJSONExclusive writes v to a brand-new file. O_EXCL makes the
// "never overwrite an older snapshot" rule race-free: two scans finishing in
// the same second can no longer both pick the same name.
func writeJSONExclusive(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), fsutil.DirMode); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	// Write to a temp file first and publish it with a hard link: the final
	// name never exists in a half-written state (a crash used to leave a
	// truncated "latest" snapshot), and link fails if the name is taken, which
	// keeps the never-overwrite rule race-free.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".snap-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), fsutil.FileMode); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if os.IsExist(err) {
			return err
		}
		// file systems without hard links: fall back to the exclusive create
		f, err2 := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fsutil.FileMode)
		if err2 != nil {
			return err2
		}
		if _, err2 = f.Write(b); err2 != nil {
			f.Close()
			os.Remove(path)
			return err2
		}
		if err2 = f.Close(); err2 != nil {
			os.Remove(path)
			return err2
		}
	}
	return nil
}

func (s Store) save(domain, kind string, t time.Time, v any) (Entry, error) {
	id := t.UTC().Format(idLayout)
	dir := s.domainDir(domain)
	if _, err := os.Stat(s.Dir); os.IsNotExist(err) {
		// brand-new data directory: stamp it with the current layout version
		if err := os.MkdirAll(s.Dir, fsutil.DirMode); err != nil {
			return Entry{}, err
		}
		if err := s.writeMarker(); err != nil {
			return Entry{}, err
		}
	}
	path := filepath.Join(dir, kind+"_"+id+".json")
	for n := 2; ; n++ { // never overwrite an older snapshot (O_EXCL, safe under concurrency)
		err := writeJSONExclusive(path, v)
		if err == nil {
			break
		}
		if !os.IsExist(err) || n > 1000 {
			return Entry{}, err
		}
		path = filepath.Join(dir, fmt.Sprintf("%s_%s-%d.json", kind, id, n))
	}
	return Entry{ID: strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), kind+"_"), ".json"), Kind: kind, Domain: domain, Path: path, Time: t.UTC()}, nil
}

func (s Store) SaveScan(snap *model.Snapshot) (Entry, error) {
	return s.save(snap.Domain, KindScan, snap.StartedAt, snap)
}

func (s Store) SaveLookalike(l *model.LookalikeScan) (Entry, error) {
	return s.save(l.Domain, KindLookalike, l.StartedAt, l)
}

// List returns entries of one kind, oldest first.
func (s Store) List(domain, kind string) ([]Entry, error) {
	dir := s.domainDir(domain)
	des, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		name := de.Name()
		if de.IsDir() || !strings.HasPrefix(name, kind+"_") || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, kind+"_"), ".json")
		ts := id
		if i := strings.IndexByte(ts, '-'); i >= 0 {
			ts = ts[:i]
		}
		t, err := time.Parse(idLayout, ts)
		if err != nil {
			continue
		}
		out = append(out, Entry{ID: id, Kind: kind, Domain: domain, Path: filepath.Join(dir, name), Time: t})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Time.Equal(out[j].Time) {
			return out[i].Time.Before(out[j].Time)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Find resolves an ID or unique ID prefix; "" means the newest entry.
func Find(entries []Entry, id string) (Entry, error) {
	if len(entries) == 0 {
		return Entry{}, fmt.Errorf("no stored scans")
	}
	if id == "" || id == "latest" {
		return entries[len(entries)-1], nil
	}
	var hit []Entry
	for _, e := range entries {
		if e.ID == id {
			return e, nil
		}
		if strings.HasPrefix(e.ID, id) {
			hit = append(hit, e)
		}
	}
	switch len(hit) {
	case 0:
		return Entry{}, fmt.Errorf("no scan with id %q (see: osintmap history)", id)
	case 1:
		return hit[0], nil
	}
	return Entry{}, fmt.Errorf("id %q is ambiguous (%d matches)", id, len(hit))
}

// Previous returns the entry immediately before e, if any.
func Previous(entries []Entry, e Entry) (Entry, bool) {
	for i, x := range entries {
		if x.ID == e.ID && i > 0 {
			return entries[i-1], true
		}
	}
	return Entry{}, false
}

func load[T any](path string) (*T, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &v, nil
}

func (s Store) LoadScan(e Entry) (*model.Snapshot, error) {
	snap, err := load[model.Snapshot](e.Path)
	if err != nil {
		return nil, err
	}
	if snap.Version > model.SnapshotVersion {
		return nil, fmt.Errorf("%s was written by a newer osintmap (snapshot version %d)", e.Path, snap.Version)
	}
	return snap, nil
}
func (s Store) LoadLookalike(e Entry) (*model.LookalikeScan, error) {
	return load[model.LookalikeScan](e.Path)
}

// UpdateScan atomically rewrites an existing stored scan (used when a scan is
// enriched later, e.g. by `osintmap leaks`). The previous file is replaced
// only after the new one is fully written.
func (s Store) UpdateScan(e Entry, snap *model.Snapshot) error {
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(e.Path), ".upd-*.tmp") // unique name: concurrent updates cannot collide
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := replaceAtomic(tmp, e.Path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// replaceAtomic performs the final rename with a short retry on Windows where
// an existing destination can briefly remain locked after a previous rename.
func replaceAtomic(from, to string) error {
	updateMu.Lock()
	defer updateMu.Unlock()
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		lastErr = os.Rename(from, to)
		if lastErr == nil {
			return nil
		}
		if runtime.GOOS != "windows" {
			return lastErr
		}
		time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
	}
	return lastErr
}
