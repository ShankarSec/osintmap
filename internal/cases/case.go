// Package cases implements Phase 8: local, reproducible investigation
// workspaces. It stores references to evidence rather than duplicating it,
// separates analyst-authored notes from collected evidence, and uses strict
// local-file security (safe names, private modes, atomic writes, corruption
// handling and a verified import path that never auto-extracts arbitrary files).
package cases

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"osintmap/internal/fsutil"
)

const (
	CaseVersion    = 1
	CaseFormat     = "osintmap-case"
	MaxCaseBytes   = int64(8 << 20)
	MaxBundleBytes = int64(32 << 20)
	MaxNoteBytes   = 1 << 20
)

var (
	caseIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,95}$`)
	noteIDRe   = regexp.MustCompile(`^N-[0-9]{4}$`)
	safeNameRe = regexp.MustCompile(`[^a-z0-9_-]+`)
)

// NoteType distinguishes analyst-authored content from collected evidence.
type NoteType string

const (
	NoteObservation NoteType = "observation"
	NoteQuestion    NoteType = "unresolved-question"
	NoteHypothesis  NoteType = "hypothesis"
	NoteConfirmed   NoteType = "confirmed-finding"
	NoteTask        NoteType = "follow-up-task"
	NoteGeneral     NoteType = "general"
)

// Note is analyst-authored text. It is never a substitute for collected
// evidence and is labelled as analyst-authored in every report.
type Note struct {
	ID             string    `json:"id"`
	Type           NoteType  `json:"type"`
	Author         string    `json:"author,omitempty"`
	Text           string    `json:"text"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
	Tags           []string  `json:"tags,omitempty"`
	LinkedEvidence []string  `json:"linked_evidence,omitempty"`
}

// AnalystObservation is an analyst-defined observation with an explicit
// subject, value and time. It is never merged into collected evidence.
type AnalystObservation struct {
	ID           string    `json:"id"`
	Subject      string    `json:"subject"`
	Value        string    `json:"value"`
	At           time.Time `json:"at"`
	Note         string    `json:"note,omitempty"`
	EvidenceRefs []string  `json:"evidence_refs,omitempty"`
}

// Target is one investigation target.
type Target struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Note  string `json:"note,omitempty"`
}

// FindingRef references a finding without duplicating its full evidence.
type FindingRef struct {
	ID         string   `json:"id"`
	Category   string   `json:"category,omitempty"`
	Asset      string   `json:"asset,omitempty"`
	Title      string   `json:"title,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`
}

// RelationshipRef references a relationship from the investigation graph.
type RelationshipRef struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	Dest       string `json:"dest"`
	Type       string `json:"type"`
	Confidence string `json:"confidence,omitempty"`
}

// SnapshotRef references a stored scan; the snapshot is not copied.
type SnapshotRef struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
}

// SourceStatus records the state of a source at the time it was observed.
type SourceStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | partial | failed | unavailable
	Error  string `json:"error,omitempty"`
}

// Case is a local investigation workspace.
type Case struct {
	Version             int                  `json:"version"`
	ID                  string               `json:"id"`
	Name                string               `json:"name"`
	Description         string               `json:"description,omitempty"`
	CreatedAt           time.Time            `json:"created_at"`
	UpdatedAt           time.Time            `json:"updated_at"`
	ClosedAt            time.Time            `json:"closed_at,omitempty"`
	ArchivedAt          time.Time            `json:"archived_at,omitempty"`
	Status              string               `json:"status"` // open | closed | archived
	Tags                []string             `json:"tags,omitempty"`
	Targets             []Target             `json:"targets,omitempty"`
	EvidenceRefs        []string             `json:"evidence_refs,omitempty"`
	Findings            []FindingRef         `json:"findings,omitempty"`
	Notes               []Note               `json:"notes,omitempty"`
	AnalystObservations []AnalystObservation `json:"analyst_observations,omitempty"`
	Relationships       []RelationshipRef    `json:"relationships,omitempty"`
	Snapshots           []SnapshotRef        `json:"snapshots,omitempty"`
	SourceStatus        []SourceStatus       `json:"source_status,omitempty"`
}

// Manifest is the integrity record for a case. Only the canonical case JSON
// is hashed; the manifest never contains secrets or evidence bodies.
type Manifest struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	CaseID      string    `json:"case_id"`
	GeneratedAt time.Time `json:"generated_at"`
	Algorithm   string    `json:"algorithm"`
	CaseHash    string    `json:"case_hash"`
}

type caseCore struct {
	Version             int                  `json:"version"`
	ID                  string               `json:"id"`
	Name                string               `json:"name"`
	Description         string               `json:"description"`
	CreatedAt           time.Time            `json:"created_at"`
	UpdatedAt           time.Time            `json:"updated_at"`
	ClosedAt            time.Time            `json:"closed_at"`
	ArchivedAt          time.Time            `json:"archived_at"`
	Status              string               `json:"status"`
	Tags                []string             `json:"tags"`
	Targets             []Target             `json:"targets"`
	EvidenceRefs        []string             `json:"evidence_refs"`
	Findings            []FindingRef         `json:"findings"`
	Notes               []Note               `json:"notes"`
	AnalystObservations []AnalystObservation `json:"analyst_observations"`
	Relationships       []RelationshipRef    `json:"relationships"`
	Snapshots           []SnapshotRef        `json:"snapshots"`
	SourceStatus        []SourceStatus       `json:"source_status"`
}

func (c Case) core() caseCore {
	return caseCore(c)
}

// Hash returns the deterministic SHA-256 of the case's canonical JSON.
func (c Case) Hash() string {
	b, err := json.Marshal(c.core())
	if err != nil {
		return HashBytes([]byte(err.Error()))
	}
	return HashBytes(b)
}

// HashBytes computes a lowercase hex SHA-256.
func HashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// NewManifest builds a manifest for a case.
func NewManifest(c Case, at time.Time) Manifest {
	return Manifest{Format: CaseFormat, Version: CaseVersion, CaseID: c.ID,
		GeneratedAt: at.UTC(), Algorithm: "sha256", CaseHash: c.Hash()}
}

// VerifyResult describes integrity and structural problems with a case.
type VerifyResult struct {
	OK        bool     `json:"ok"`
	HashMatch bool     `json:"hash_match"`
	Problems  []string `json:"problems,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

// Verify checks a case against a manifest and validates its structure.
func Verify(c Case, m Manifest) VerifyResult {
	res := VerifyResult{HashMatch: strings.EqualFold(m.CaseHash, c.Hash())}
	if m.Format != CaseFormat || m.Version != CaseVersion || m.Algorithm != "sha256" {
		res.Problems = append(res.Problems, "unsupported manifest format/version/algorithm")
	}
	if m.CaseID != c.ID {
		res.Problems = append(res.Problems, "manifest case ID mismatch")
	}
	if !res.HashMatch {
		res.Problems = append(res.Problems, "case hash mismatch (content modified)")
	}
	if c.Version != CaseVersion {
		res.Problems = append(res.Problems, "unsupported case version")
	}
	if !caseIDRe.MatchString(c.ID) {
		res.Problems = append(res.Problems, "unsafe case ID")
	}
	seenNotes := map[string]bool{}
	for _, n := range c.Notes {
		if !noteIDRe.MatchString(n.ID) {
			res.Problems = append(res.Problems, "invalid note ID "+n.ID)
		}
		if seenNotes[n.ID] {
			res.Problems = append(res.Problems, "duplicate note ID "+n.ID)
		}
		seenNotes[n.ID] = true
		if len(n.Text) > MaxNoteBytes {
			res.Problems = append(res.Problems, "note "+n.ID+" exceeds size limit")
		}
	}
	seenEvidence := map[string]bool{}
	for _, e := range c.EvidenceRefs {
		if e == "" || strings.ContainsAny(e, "/\\\x00") || seenEvidence[e] {
			res.Problems = append(res.Problems, "invalid or duplicate evidence reference")
		}
		seenEvidence[e] = true
	}
	if len(c.Notes) == 0 {
		res.Warnings = append(res.Warnings, "case has no analyst notes")
	}
	res.OK = len(res.Problems) == 0
	return res
}

// SafeName converts a human name into a safe case-name fragment.
func SafeName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = safeNameRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		s = "case"
	}
	return s
}

// Store stores cases under Dir. Every case is a private directory containing
// case.json and manifest.json.
type Store struct{ Dir string }

func (s Store) caseDir(id string) (string, error) {
	if !caseIDRe.MatchString(id) {
		return "", fmt.Errorf("unsafe case ID %q", id)
	}
	return filepath.Join(s.Dir, id), nil
}

// atomicWrite writes v to path without ever leaving a partial file.
func atomicWrite(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if int64(len(b)) > MaxCaseBytes {
		return fmt.Errorf("case exceeds %d bytes", MaxCaseBytes)
	}
	if err := os.MkdirAll(filepath.Dir(path), fsutil.DirMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".case-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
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
	if err := os.Chmod(name, fsutil.FileMode); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// NewCase creates an in-memory case with safe defaults.
func NewCase(name, description string, now time.Time) (Case, error) {
	if strings.TrimSpace(name) == "" {
		return Case{}, errors.New("case name is required")
	}
	if len(name) > 200 || len(description) > 8000 {
		return Case{}, errors.New("case name or description too long")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c := Case{Version: CaseVersion,
		ID:   SafeName(name) + "-" + strings.ToLower(now.UTC().Format("20060102T150405Z")),
		Name: name, Description: description, CreatedAt: now.UTC(),
		UpdatedAt: now.UTC(), Status: "open"}
	if len(c.ID) > 95 {
		c.ID = c.ID[:95]
	}
	return c, nil
}

// Create persists a new case. It refuses to overwrite any existing directory.
func (s Store) Create(c Case) (Case, error) {
	dir, err := s.caseDir(c.ID)
	if err != nil {
		return c, err
	}
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return c, fmt.Errorf("case path is a symlink: %s", dir)
		}
		return c, fmt.Errorf("case %s already exists", c.ID)
	}
	if err := os.MkdirAll(s.Dir, fsutil.DirMode); err != nil {
		return c, err
	}
	if err := os.Mkdir(dir, fsutil.DirMode); err != nil {
		return c, err
	}
	c.CreatedAt, c.UpdatedAt = c.CreatedAt.UTC(), c.UpdatedAt.UTC()
	if err := atomicWrite(filepath.Join(dir, "case.json"), c); err != nil {
		return c, err
	}
	return c, atomicWrite(filepath.Join(dir, "manifest.json"), NewManifest(c, time.Now().UTC()))
}

// load reads a case and its manifest from a validated directory.
func (s Store) load(id string) (Case, Manifest, string, error) {
	dir, err := s.caseDir(id)
	if err != nil {
		return Case{}, Manifest{}, "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return Case{}, Manifest{}, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Case{}, Manifest{}, "", fmt.Errorf("refusing symlinked case directory %s", dir)
	}
	cb, err := os.ReadFile(filepath.Join(dir, "case.json"))
	if err != nil {
		return Case{}, Manifest{}, "", err
	}
	if int64(len(cb)) > MaxCaseBytes {
		return Case{}, Manifest{}, "", fmt.Errorf("case file exceeds %d bytes", MaxCaseBytes)
	}
	mb, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Case{}, Manifest{}, "", err
	}
	var c Case
	var m Manifest
	if err := json.Unmarshal(cb, &c); err != nil {
		return Case{}, Manifest{}, "", fmt.Errorf("corrupt case file: %w", err)
	}
	if err := json.Unmarshal(mb, &m); err != nil {
		return Case{}, Manifest{}, "", fmt.Errorf("corrupt case manifest: %w", err)
	}
	return c, m, dir, nil
}

// Open loads a case and verifies its integrity.
func (s Store) Open(id string) (Case, error) {
	c, m, _, err := s.load(id)
	if err != nil {
		return Case{}, err
	}
	res := Verify(c, m)
	if !res.OK {
		return Case{}, fmt.Errorf("case integrity check failed: %s", strings.Join(res.Problems, "; "))
	}
	return c, nil
}

// Update atomically rewrites a case after structural validation.
func (s Store) Update(c Case) error {
	dir, err := s.caseDir(c.ID)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(dir); err != nil {
		return err
	}
	c.UpdatedAt = time.Now().UTC()
	if err := atomicWrite(filepath.Join(dir, "case.json"), c); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, "manifest.json"), NewManifest(c, c.UpdatedAt))
}

// List returns case summaries in stable ID order. Cases that fail to load are
// reported with an error string rather than silently skipped.
func (s Store) List() ([]Case, []string, error) {
	des, err := os.ReadDir(s.Dir)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var out []Case
	var problems []string
	for _, de := range des {
		if !de.IsDir() || !caseIDRe.MatchString(de.Name()) {
			continue
		}
		c, err := s.Open(de.Name())
		if err != nil {
			problems = append(problems, de.Name()+": "+err.Error())
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, problems, nil
}

// Close marks a case closed without deleting any data.
func (s Store) Close(id string) error {
	c, err := s.Open(id)
	if err != nil {
		return err
	}
	if c.Status == "archived" {
		return errors.New("archived cases cannot be closed; restore them first")
	}
	c.Status = "closed"
	c.ClosedAt = time.Now().UTC()
	return s.Update(c)
}

// Archive marks a case archived. The data stays in place; no files are moved.
func (s Store) Archive(id string) error {
	c, err := s.Open(id)
	if err != nil {
		return err
	}
	c.Status = "archived"
	c.ArchivedAt = time.Now().UTC()
	return s.Update(c)
}

// Verify checks a stored case's integrity.
func (s Store) Verify(id string) (VerifyResult, error) {
	c, m, _, err := s.load(id)
	if err != nil {
		return VerifyResult{}, err
	}
	return Verify(c, m), nil
}

// nextNoteID returns the next sequential note ID.
func nextNoteID(c Case) string {
	max := 0
	for _, n := range c.Notes {
		var v int
		if _, err := fmt.Sscanf(n.ID, "N-%d", &v); err == nil && v > max {
			max = v
		}
	}
	return fmt.Sprintf("N-%04d", max+1)
}

// AddNote appends an analyst note. Notes are never converted into evidence.
func (s Store) AddNote(id string, n Note) (Note, error) {
	c, err := s.Open(id)
	if err != nil {
		return Note{}, err
	}
	if len(n.Text) == 0 || len(n.Text) > MaxNoteBytes {
		return Note{}, fmt.Errorf("note text must be 1..%d bytes", MaxNoteBytes)
	}
	if n.Type == "" {
		n.Type = NoteGeneral
	}
	switch n.Type {
	case NoteObservation, NoteQuestion, NoteHypothesis, NoteConfirmed, NoteTask, NoteGeneral:
	default:
		return Note{}, fmt.Errorf("unknown note type %q", n.Type)
	}
	now := time.Now().UTC()
	n.ID = nextNoteID(c)
	n.CreatedAt = now
	n.UpdatedAt = time.Time{}
	c.Notes = append(c.Notes, n)
	if err := s.Update(c); err != nil {
		return Note{}, err
	}
	return n, nil
}

// Export writes a deterministic tar.gz bundle containing only case.json and
// manifest.json. No arbitrary paths, symlinks or extra files are included.
func (s Store) Export(id, path string) error {
	c, m, _, err := s.load(id)
	if err != nil {
		return err
	}
	res := Verify(c, m)
	if !res.OK {
		return fmt.Errorf("cannot export a case that fails verification: %s", strings.Join(res.Problems, "; "))
	}
	cb, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	cb = append(cb, '\n')
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	mb = append(mb, '\n')
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, f := range []struct {
		name string
		body []byte
	}{{"case.json", cb}, {"manifest.json", mb}} {
		hdr := &tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.body)),
			Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0).UTC()}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(f.body); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if int64(buf.Len()) > MaxBundleBytes {
		return fmt.Errorf("case bundle exceeds %d bytes", MaxBundleBytes)
	}
	return os.WriteFile(path, buf.Bytes(), fsutil.FileMode)
}

// Import reads a bundle in memory, validates every entry and stores only the
// normalized JSON. It never extracts files to the filesystem and never
// follows symlinks or links.
func (s Store) Import(path string) (Case, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Case{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Case{}, errors.New("refusing symlinked case bundle")
	}
	if info.Size() > MaxBundleBytes {
		return Case{}, fmt.Errorf("case bundle exceeds %d bytes", MaxBundleBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return Case{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxBundleBytes+1))
	if err != nil || int64(len(b)) > MaxBundleBytes {
		return Case{}, errors.New("failed to read case bundle")
	}
	return s.importBundle(b)
}

// importBundle validates an in-memory bundle. It is shared by Import and the
// fuzz target so both exercise exactly the same archive checks.
func (s Store) importBundle(b []byte) (Case, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return Case{}, fmt.Errorf("invalid case bundle: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(io.LimitReader(zr, MaxBundleBytes+1))
	files := map[string][]byte{}
	count := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Case{}, fmt.Errorf("corrupt case bundle: %w", err)
		}
		count++
		if count > 8 {
			return Case{}, errors.New("case bundle has too many entries")
		}
		if hdr.Name != "case.json" && hdr.Name != "manifest.json" {
			return Case{}, fmt.Errorf("unexpected bundle entry %q", hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg {
			return Case{}, fmt.Errorf("refusing non-regular bundle entry %q", hdr.Name)
		}
		if hdr.Size > MaxCaseBytes {
			return Case{}, errors.New("bundle entry exceeds size limit")
		}
		b, err := io.ReadAll(io.LimitReader(tr, MaxCaseBytes+1))
		if err != nil || int64(len(b)) > MaxCaseBytes {
			return Case{}, errors.New("failed to read bundle entry")
		}
		files[hdr.Name] = b
	}
	cb, ok1 := files["case.json"]
	mb, ok2 := files["manifest.json"]
	if !ok1 || !ok2 {
		return Case{}, errors.New("case bundle is missing case.json or manifest.json")
	}
	var c Case
	var m Manifest
	if err := json.Unmarshal(cb, &c); err != nil {
		return Case{}, fmt.Errorf("corrupt case in bundle: %w", err)
	}
	if err := json.Unmarshal(mb, &m); err != nil {
		return Case{}, fmt.Errorf("corrupt manifest in bundle: %w", err)
	}
	res := Verify(c, m)
	if !res.OK {
		return Case{}, fmt.Errorf("imported case failed verification: %s", strings.Join(res.Problems, "; "))
	}
	return s.Create(c)
}
