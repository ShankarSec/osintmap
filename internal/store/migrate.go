package store

import (
	"encoding/json"
	"fmt"
	"os"
	"osintmap/internal/fsutil"
	"path/filepath"
	"strings"
	"time"

	"osintmap/internal/model"
)

// SchemaFile records which layout the data directory uses.
const SchemaFile = "schema_version.json"

// CurrentSchema is the layout written by this version of osintmap.
//
//	0  no marker file: data written by Stages 1-5 (snapshot version 1)
//	2  Stage 6/7: snapshots may carry leaks and risk sections; data dir has a
//	   marker file and a backup of whatever was migrated
const CurrentSchema = 2

type schemaDoc struct {
	SchemaVersion int       `json:"schema_version"`
	MigratedAt    time.Time `json:"migrated_at"`
	Tool          string    `json:"tool,omitempty"`
}

// SchemaVersion reads the marker (0 when it does not exist yet).
func (s Store) SchemaVersion() (int, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, SchemaFile))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var d schemaDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return 0, fmt.Errorf("%s: %w", SchemaFile, err)
	}
	return d.SchemaVersion, nil
}

// MigrationReport says what Migrate did.
type MigrationReport struct {
	From, To int
	Upgraded int // snapshot files rewritten
	Backup   string
}

// Migrate upgrades an existing data directory in place. It is safe to call on
// every start: it does nothing when the directory is current, never deletes
// anything (originals are copied to <data>/backup-schema-v<N>/ first) and
// refuses to touch data written by a newer osintmap.
func (s Store) Migrate() (MigrationReport, error) {
	rep := MigrationReport{To: CurrentSchema}
	if _, err := os.Stat(s.Dir); os.IsNotExist(err) {
		// fresh install: nothing to migrate and nothing to create yet; the
		// marker is written together with the first saved scan (see save)
		rep.From = CurrentSchema
		return rep, nil
	}
	from, err := s.SchemaVersion()
	if err != nil {
		return rep, err
	}
	rep.From = from
	if from > CurrentSchema {
		return rep, fmt.Errorf("data directory %s uses schema %d, newer than this osintmap (%d): upgrade osintmap", s.Dir, from, CurrentSchema)
	}
	if from == CurrentSchema {
		return rep, nil
	}
	backup := filepath.Join(s.Dir, fmt.Sprintf("backup-schema-v%d", from))
	snapRoot := filepath.Join(s.Dir, "snapshots")
	err = filepath.WalkDir(snapRoot, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			if os.IsNotExist(werr) {
				return nil
			}
			return werr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		up, changed, err := upgradeSnapshotJSON(d.Name(), raw)
		if err != nil {
			return fmt.Errorf("migrating %s: %w", p, err)
		}
		if !changed {
			return nil
		}
		rel, _ := filepath.Rel(s.Dir, p)
		bp := filepath.Join(backup, rel)
		if err := os.MkdirAll(filepath.Dir(bp), fsutil.DirMode); err != nil {
			return err
		}
		if err := os.WriteFile(bp, raw, fsutil.FileMode); err != nil {
			return err
		}
		// A unique temp name plus fsync avoids collisions with stale .tmp files
		// and a half-written snapshot if the process stops mid-migration.
		f, err := os.CreateTemp(filepath.Dir(p), ".mig-*.tmp")
		if err != nil {
			return err
		}
		tmpName := f.Name()
		defer os.Remove(tmpName)
		if _, err := f.Write(up); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		if err := f.Chmod(fsutil.FileMode); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if err := os.Rename(tmpName, p); err != nil {
			return err
		}
		rep.Upgraded++
		return nil
	})
	if err != nil {
		return rep, err
	}
	if rep.Upgraded > 0 {
		rep.Backup = backup
	}
	return rep, s.writeMarker()
}

func (s Store) writeMarker() error {
	doc, _ := json.MarshalIndent(schemaDoc{SchemaVersion: CurrentSchema, MigratedAt: time.Now().UTC(), Tool: "osintmap"}, "", "  ")
	return os.WriteFile(filepath.Join(s.Dir, SchemaFile), append(doc, '\n'), fsutil.FileMode)
}

// upgradeSnapshotJSON bumps a stored scan from version 1 to 2. Only scan files
// (scan_*.json) carry a snapshot version; look-alike files are left alone.
func upgradeSnapshotJSON(name string, raw []byte) ([]byte, bool, error) {
	if !strings.HasPrefix(name, KindScan+"_") {
		return nil, false, nil
	}
	var snap model.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, false, err
	}
	if snap.Version >= model.SnapshotVersion {
		return nil, false, nil
	}
	snap.Version = model.SnapshotVersion
	out, err := json.MarshalIndent(&snap, "", "  ")
	return out, true, err
}
