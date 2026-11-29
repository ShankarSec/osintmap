// Provenance, lineage, integrity and quality for evidence records.
//
// This file extends the existing evidence log without changing it. It adds a
// typed provenance record for every observation, explicit parent/child
// references, deterministic hashing, a tamper-evident manifest, lineage
// analysis with cycle detection, and an explainable (heuristic) quality score.
//
// A hash here establishes integrity relative to the hashed bytes. It does NOT
// prove the source authentic or the underlying claim true.
package evidence

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"osintmap/internal/fsutil"
	"osintmap/internal/model"
)

// ProvenanceVersion is the schema version of the provenance envelope.
const ProvenanceVersion = 1

const (
	ProvenanceFormat = "osintmap-evidence-provenance"
	HashAlgorithm    = "sha256"
	MaxExportBytes   = int64(64 << 20)
)

// Class distinguishes raw observations from derived artefacts.
type Class string

const (
	ClassRaw        Class = "raw"
	ClassNormalized Class = "normalized"
	ClassDerived    Class = "derived"
	ClassFinding    Class = "finding"
	ClassEntity     Class = "entity"
	ClassPath       Class = "path"
	ClassReport     Class = "report"
	ClassSnapshot   Class = "snapshot"
)

// CollectionStatus describes whether a collection actually produced data.
// A failed or unavailable source must never be read as a negative finding.
type CollectionStatus string

const (
	StatusCollected    CollectionStatus = "collected"
	StatusPartial      CollectionStatus = "partial"
	StatusFailed       CollectionStatus = "failed"
	StatusUnavailable  CollectionStatus = "unavailable"
	StatusNotAttempted CollectionStatus = "not_attempted"
	StatusUnknown      CollectionStatus = "unknown"
)

// Transformation is one documented, ordered transformation step.
type Transformation struct {
	Step        int       `json:"step"`
	Kind        string    `json:"kind"` // normalize | decode | derive | dedupe | infer | aggregate | redact
	Description string    `json:"description"`
	At          time.Time `json:"at,omitempty"`
	InputHash   string    `json:"input_hash,omitempty"`
	OutputHash  string    `json:"output_hash,omitempty"`
}

// QualityDimension is a single, explainable quality factor. Scores are in
// [0,1]; they are heuristic judgements, not measurements of truth.
type QualityDimension struct {
	Name   string  `json:"name"`
	Score  float64 `json:"score"`
	Weight float64 `json:"weight"`
	Reason string  `json:"reason"`
}

// QualityReport is the result of EvaluateQuality.
type QualityReport struct {
	Overall            float64            `json:"overall"`
	Dimensions         []QualityDimension `json:"dimensions"`
	IndependentSources int                `json:"independent_sources"`
	ConflictCount      int                `json:"conflict_count"`
	Explanation        string             `json:"explanation"`
}

// Provenance is a single evidence record with its origin, transformations and
// relationships. All fields are typed and JSON-tag stable.
type Provenance struct {
	Version         int               `json:"version"`
	ID              string            `json:"id"`
	Class           Class             `json:"class"`
	Category        string            `json:"category"`
	Subject         string            `json:"subject,omitempty"`
	SourceName      string            `json:"source_name"`
	SourceID        string            `json:"source_id,omitempty"`
	Method          string            `json:"collection_method,omitempty"`
	CollectedAt     time.Time         `json:"collected_at"`
	ObservedAt      time.Time         `json:"observed_at,omitempty"`
	OriginalValue   string            `json:"original_value,omitempty"`
	NormalizedValue string            `json:"normalized_value,omitempty"`
	Reference       string            `json:"reference,omitempty"`
	Status          CollectionStatus  `json:"collection_status"`
	ContentHash     string            `json:"content_hash,omitempty"`
	Transformations []Transformation  `json:"transformations,omitempty"`
	ParentIDs       []string          `json:"parent_ids,omitempty"`
	FindingIDs      []string          `json:"finding_ids,omitempty"`
	EntityIDs       []string          `json:"entity_ids,omitempty"`
	Confidence      string            `json:"confidence,omitempty"`
	IntegrityHash   string            `json:"integrity_hash,omitempty"`
	Metadata        map[string]string `json:"metadata,omitempty"`
	Quality         *QualityReport    `json:"quality,omitempty"`
}

// provenanceCore is the exact set of fields covered by IntegrityHash. Derived
// Quality and the hash itself are intentionally excluded.
type provenanceCore struct {
	Version         int               `json:"version"`
	ID              string            `json:"id"`
	Class           Class             `json:"class"`
	Category        string            `json:"category"`
	Subject         string            `json:"subject"`
	SourceName      string            `json:"source_name"`
	SourceID        string            `json:"source_id"`
	Method          string            `json:"collection_method"`
	CollectedAt     time.Time         `json:"collected_at"`
	ObservedAt      time.Time         `json:"observed_at"`
	OriginalValue   string            `json:"original_value"`
	NormalizedValue string            `json:"normalized_value"`
	Reference       string            `json:"reference"`
	Status          CollectionStatus  `json:"collection_status"`
	ContentHash     string            `json:"content_hash"`
	Transformations []Transformation  `json:"transformations"`
	ParentIDs       []string          `json:"parent_ids"`
	FindingIDs      []string          `json:"finding_ids"`
	EntityIDs       []string          `json:"entity_ids"`
	Confidence      string            `json:"confidence"`
	Metadata        map[string]string `json:"metadata"`
}

// normStrings collapses nil and empty slices to one representation. Without
// this, a record hashed before JSON export (empty slice -> `[]`) would hash
// differently after import (omitempty drops the field -> nil -> `null`).
func normStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return in
}

func (p Provenance) core() provenanceCore {
	var metadata map[string]string
	if len(p.Metadata) > 0 {
		metadata = p.Metadata
	}
	var transformations []Transformation
	if len(p.Transformations) > 0 {
		transformations = p.Transformations
	}
	return provenanceCore{
		Version: p.Version, ID: p.ID, Class: p.Class, Category: p.Category,
		Subject: p.Subject, SourceName: p.SourceName, SourceID: p.SourceID,
		Method: p.Method, CollectedAt: p.CollectedAt, ObservedAt: p.ObservedAt,
		OriginalValue: p.OriginalValue, NormalizedValue: p.NormalizedValue,
		Reference: p.Reference, Status: p.Status, ContentHash: p.ContentHash,
		Transformations: transformations, ParentIDs: normStrings(p.ParentIDs),
		FindingIDs: normStrings(p.FindingIDs), EntityIDs: normStrings(p.EntityIDs),
		Confidence: p.Confidence, Metadata: metadata,
	}
}

// ComputeHash returns the SHA-256 of the deterministic core serialization.
func (p Provenance) ComputeHash() string {
	b, err := json.Marshal(p.core())
	if err != nil {
		// The core contains only marshalable types; this cannot happen in
		// practice. Returning a hash of the error text keeps the function
		// total without fabricating evidence.
		return Hash([]byte("marshal error: " + err.Error()))
	}
	return Hash(b)
}

// WithHash returns a copy with a freshly computed integrity hash.
func (p Provenance) WithHash() Provenance {
	p.IntegrityHash = p.ComputeHash()
	return p
}

// VerifyIntegrity reports whether the stored hash still matches the record.
func (p Provenance) VerifyIntegrity() bool {
	return p.IntegrityHash != "" && strings.EqualFold(p.IntegrityHash, p.ComputeHash())
}

// FromEvidence converts an existing model.Evidence record into a provenance
// record. It never invents a timestamp or a source.
func FromEvidence(e model.Evidence) Provenance {
	status := StatusCollected
	raw := strings.ToLower(strings.TrimSpace(e.Status))
	switch raw {
	case "error", "invalid", "failed", "timeout":
		status = StatusFailed
	case "partial":
		status = StatusPartial
	case "unavailable", "429":
		status = StatusUnavailable
	case "", "not_attempted":
		status = StatusCollected
	default:
		// The HTTP collector stores the numeric status code as the evidence
		// status. Anything >= 400 is not a successful collection.
		if code, err := strconv.Atoi(raw); err == nil {
			switch {
			case code == 429:
				status = StatusUnavailable
			case code >= 400:
				status = StatusFailed
			}
		}
	}
	method := "collection"
	switch strings.ToLower(e.Kind) {
	case "http":
		method = "http-get"
	case "dns":
		method = "dns-query"
	case "rdap":
		method = "rdap-query"
	case "tls":
		method = "certificate-transparency"
	}
	p := Provenance{
		Version: ProvenanceVersion, ID: e.ID, Class: ClassRaw,
		Category: e.Kind, Subject: e.Target, SourceName: e.Source,
		SourceID: e.Source, Method: method, CollectedAt: e.FetchedAt,
		ObservedAt: e.FetchedAt, OriginalValue: e.Target,
		NormalizedValue: strings.ToLower(strings.TrimSpace(e.Target)),
		Reference:       e.Target, Status: status, ContentHash: e.SHA256,
	}
	if e.Cached {
		p.Metadata = map[string]string{"cached": "true"}
	}
	if e.Note != "" {
		if p.Metadata == nil {
			p.Metadata = map[string]string{}
		}
		p.Metadata["note"] = e.Note
	}
	return p.WithHash()
}

// DeriveSpec describes a derived observation. All timestamps are explicit so
// callers stay deterministic; zero At means "inherit the parent's time".
type DeriveSpec struct {
	ID              string
	Class           Class
	Category        string
	Subject         string
	OriginalValue   string
	NormalizedValue string
	Reference       string
	SourceName      string
	SourceID        string
	Method          string
	Confidence      string
	At              time.Time
	Transformation  Transformation
	FindingIDs      []string
	EntityIDs       []string
}

// Derive creates a child record linked to parent. It copies the parent's
// transformation history and appends one documented step.
func Derive(parent Provenance, spec DeriveSpec) Provenance {
	p := Provenance{
		Version: ProvenanceVersion, ID: spec.ID, Class: spec.Class,
		Category: spec.Category, Subject: spec.Subject,
		SourceName: spec.SourceName, SourceID: spec.SourceID, Method: spec.Method,
		OriginalValue: spec.OriginalValue, NormalizedValue: spec.NormalizedValue,
		Reference: spec.Reference, Status: parent.Status,
		CollectedAt: parent.CollectedAt, ObservedAt: parent.ObservedAt,
		ParentIDs: []string{parent.ID}, FindingIDs: append([]string{}, spec.FindingIDs...),
		EntityIDs: append([]string{}, spec.EntityIDs...), Confidence: spec.Confidence,
	}
	if p.SourceName == "" {
		p.SourceName = parent.SourceName
	}
	if p.SourceID == "" {
		p.SourceID = parent.SourceID
	}
	if p.Method == "" {
		p.Method = parent.Method
	}
	if p.Subject == "" {
		p.Subject = parent.Subject
	}
	if !spec.At.IsZero() {
		p.CollectedAt = spec.At.UTC()
		if p.ObservedAt.IsZero() {
			p.ObservedAt = p.CollectedAt
		}
	}
	p.Transformations = append(append([]Transformation{}, parent.Transformations...), spec.Transformation)
	for i := range p.Transformations {
		p.Transformations[i].Step = i + 1
	}
	p.ContentHash = HashString(p.NormalizedValue)
	return p.WithHash()
}

// LineageEdge is a parent -> child reference.
type LineageEdge struct {
	Parent string `json:"parent"`
	Child  string `json:"child"`
}

// Lineage is the result of BuildLineage. Cycles and missing parents are
// reported explicitly; they are never silently repaired.
type Lineage struct {
	Roots          []string      `json:"roots"`
	Nodes          []Provenance  `json:"nodes"`
	Edges          []LineageEdge `json:"edges"`
	MissingParents []string      `json:"missing_parents,omitempty"`
	Cycles         [][]string    `json:"cycles,omitempty"`
	Duplicates     []string      `json:"duplicates,omitempty"`
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// BuildLineage links observations, derived records, findings and entities
// through parent references. It detects duplicate IDs, dangling parents and
// circular references without mutating the input.
func BuildLineage(items []Provenance) Lineage {
	byID := make(map[string]Provenance, len(items))
	var duplicates []string
	var ordered []string
	for _, p := range items {
		if _, ok := byID[p.ID]; ok {
			duplicates = append(duplicates, p.ID)
			continue
		}
		byID[p.ID] = p
		ordered = append(ordered, p.ID)
	}
	sort.Strings(ordered)
	l := Lineage{Nodes: make([]Provenance, 0, len(ordered)), Duplicates: uniqueSorted(duplicates)}
	parentOf := map[string][]string{}
	var missing []string
	for _, id := range ordered {
		p := byID[id]
		l.Nodes = append(l.Nodes, p)
		if len(p.ParentIDs) == 0 {
			l.Roots = append(l.Roots, id)
		}
		for _, parent := range uniqueSorted(p.ParentIDs) {
			if _, ok := byID[parent]; !ok {
				missing = append(missing, parent+" (parent of "+id+")")
			}
			l.Edges = append(l.Edges, LineageEdge{Parent: parent, Child: id})
			parentOf[id] = append(parentOf[id], parent)
		}
	}
	l.MissingParents = uniqueSorted(missing)

	// Iterative DFS with an explicit stack: no unbounded recursion.
	state := make(map[string]int, len(ordered))
	seenCycle := map[string]bool{}
	for _, start := range ordered {
		if state[start] != 0 {
			continue
		}
		type frame struct {
			id    string
			index int
		}
		stack := []frame{{id: start}}
		path := []string{start}
		state[start] = 1
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			children := parentOf[top.id]
			if top.index >= len(children) {
				state[top.id] = 2
				stack = stack[:len(stack)-1]
				if len(path) > 0 {
					path = path[:len(path)-1]
				}
				continue
			}
			child := children[top.index]
			top.index++
			switch state[child] {
			case 0:
				state[child] = 1
				stack = append(stack, frame{id: child})
				path = append(path, child)
			case 1:
				at := -1
				for i, v := range path {
					if v == child {
						at = i
						break
					}
				}
				if at >= 0 {
					cycle := append([]string{}, path[at:]...)
					cycle = append(cycle, child)
					key := strings.Join(cycle, "->")
					if !seenCycle[key] {
						seenCycle[key] = true
						l.Cycles = append(l.Cycles, cycle)
					}
				}
			}
		}
	}
	sort.Slice(l.Edges, func(i, j int) bool {
		if l.Edges[i].Parent != l.Edges[j].Parent {
			return l.Edges[i].Parent < l.Edges[j].Parent
		}
		return l.Edges[i].Child < l.Edges[j].Child
	})
	sort.Strings(l.Roots)
	return l
}

// Ancestors walks parent links up to the roots; cycles terminate safely.
func (l Lineage) Ancestors(id string) []string {
	parents := map[string][]string{}
	for _, e := range l.Edges {
		parents[e.Child] = append(parents[e.Child], e.Parent)
	}
	seen := map[string]bool{}
	var out []string
	queue := append([]string{}, parents[id]...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur] {
			continue
		}
		seen[cur] = true
		out = append(out, cur)
		queue = append(queue, parents[cur]...)
	}
	sort.Strings(out)
	return out
}

// Descendants walks child links down from id; cycles terminate safely.
func (l Lineage) Descendants(id string) []string {
	children := map[string][]string{}
	for _, e := range l.Edges {
		children[e.Parent] = append(children[e.Parent], e.Child)
	}
	seen := map[string]bool{}
	var out []string
	queue := append([]string{}, children[id]...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur] {
			continue
		}
		seen[cur] = true
		out = append(out, cur)
		queue = append(queue, children[cur]...)
	}
	sort.Strings(out)
	return out
}

// ManifestEntry is one hash line in an evidence manifest.
type ManifestEntry struct {
	ID            string   `json:"id"`
	IntegrityHash string   `json:"integrity_hash"`
	ContentHash   string   `json:"content_hash,omitempty"`
	Parents       []string `json:"parents,omitempty"`
}

// Manifest is a tamper-evident list of evidence records.
type Manifest struct {
	Format      string          `json:"format"`
	Version     int             `json:"version"`
	GeneratedAt time.Time       `json:"generated_at"`
	Algorithm   string          `json:"algorithm"`
	Count       int             `json:"count"`
	Entries     []ManifestEntry `json:"entries"`
	Hash        string          `json:"hash,omitempty"`
}

type manifestCore struct {
	Format      string          `json:"format"`
	Version     int             `json:"version"`
	GeneratedAt time.Time       `json:"generated_at"`
	Algorithm   string          `json:"algorithm"`
	Count       int             `json:"count"`
	Entries     []ManifestEntry `json:"entries"`
}

func (m Manifest) core() manifestCore {
	var entries []ManifestEntry
	if len(m.Entries) > 0 {
		entries = make([]ManifestEntry, 0, len(m.Entries))
		for _, e := range m.Entries {
			e.Parents = normStrings(e.Parents)
			entries = append(entries, e)
		}
	}
	return manifestCore{Format: m.Format, Version: m.Version, GeneratedAt: m.GeneratedAt,
		Algorithm: m.Algorithm, Count: m.Count, Entries: entries}
}

// ComputeHash hashes the manifest without its own hash field.
func (m Manifest) ComputeHash() string {
	b, err := json.Marshal(m.core())
	if err != nil {
		return Hash([]byte("marshal error: " + err.Error()))
	}
	return Hash(b)
}

func (m Manifest) WithHash() Manifest {
	m.Hash = m.ComputeHash()
	return m
}

// VerifyIntegrity reports whether the manifest hash matches its entries.
func (m Manifest) VerifyIntegrity() bool {
	return m.Hash != "" && strings.EqualFold(m.Hash, m.ComputeHash())
}

// BuildManifest creates a deterministic manifest from a set of records.
func BuildManifest(items []Provenance, now time.Time) Manifest {
	entries := make([]ManifestEntry, 0, len(items))
	byID := make(map[string]Provenance, len(items))
	for _, p := range items {
		byID[p.ID] = p
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := byID[id]
		entries = append(entries, ManifestEntry{
			ID: p.ID, IntegrityHash: p.IntegrityHash, ContentHash: p.ContentHash,
			Parents: append([]string{}, p.ParentIDs...),
		})
	}
	m := Manifest{Format: ProvenanceFormat, Version: ProvenanceVersion,
		GeneratedAt: now.UTC(), Algorithm: HashAlgorithm, Count: len(entries), Entries: entries}
	return m.WithHash()
}

// ManifestResult classifies every discrepancy between a manifest and records.
type ManifestResult struct {
	OK             []string `json:"ok"`
	Missing        []string `json:"missing,omitempty"`
	Modified       []string `json:"modified,omitempty"`
	Extra          []string `json:"extra,omitempty"`
	InvalidParents []string `json:"invalid_parents,omitempty"`
	Duplicates     []string `json:"duplicates,omitempty"`
	HashMismatch   bool     `json:"hash_mismatch"`
	BadFormat      bool     `json:"bad_format,omitempty"`
	Reasons        []string `json:"reasons,omitempty"`
}

// Clean is true only when the manifest and all records agree.
func (r ManifestResult) Clean() bool {
	return !r.HashMismatch && !r.BadFormat && len(r.Missing) == 0 && len(r.Modified) == 0 &&
		len(r.Extra) == 0 && len(r.InvalidParents) == 0 && len(r.Duplicates) == 0
}

// Verify checks a manifest against a set of records without mutating either.
func (m Manifest) Verify(items []Provenance) ManifestResult {
	r := ManifestResult{}
	if m.Format != ProvenanceFormat || m.Version != ProvenanceVersion || m.Algorithm != HashAlgorithm {
		r.BadFormat = true
		r.Reasons = append(r.Reasons, "unsupported manifest format/version/algorithm")
	}
	if !m.VerifyIntegrity() {
		r.HashMismatch = true
		r.Reasons = append(r.Reasons, "manifest hash does not match its entries")
	}
	if m.Count != len(m.Entries) {
		r.HashMismatch = true
		r.Reasons = append(r.Reasons, "manifest count does not match entries")
	}
	byID := make(map[string]Provenance, len(items))
	for _, p := range items {
		if _, exists := byID[p.ID]; exists {
			r.Duplicates = append(r.Duplicates, p.ID)
		}
		byID[p.ID] = p
	}
	r.Duplicates = uniqueSorted(r.Duplicates)
	listed := map[string]bool{}
	for _, e := range m.Entries {
		if listed[e.ID] {
			r.Duplicates = append(r.Duplicates, e.ID)
			continue
		}
		listed[e.ID] = true
		p, ok := byID[e.ID]
		if !ok {
			r.Missing = append(r.Missing, e.ID)
			continue
		}
		if !strings.EqualFold(p.IntegrityHash, e.IntegrityHash) || !p.VerifyIntegrity() {
			r.Modified = append(r.Modified, e.ID)
		}
		if !strings.EqualFold(p.ContentHash, e.ContentHash) {
			r.Modified = uniqueSorted(append(r.Modified, e.ID))
		}
		for _, parent := range e.Parents {
			if !listed[parent] {
				if _, ok := byID[parent]; !ok {
					r.InvalidParents = append(r.InvalidParents, e.ID+" -> "+parent)
				}
			}
		}
	}
	for _, p := range items {
		if !listed[p.ID] {
			r.Extra = append(r.Extra, p.ID)
		}
	}
	r.Missing = uniqueSorted(r.Missing)
	r.Modified = uniqueSorted(r.Modified)
	r.Extra = uniqueSorted(r.Extra)
	r.InvalidParents = uniqueSorted(r.InvalidParents)
	for _, id := range r.Missing {
		r.Reasons = append(r.Reasons, "missing evidence "+id)
	}
	for _, id := range r.Modified {
		r.Reasons = append(r.Reasons, "modified evidence "+id)
	}
	return r
}

// ExportFile is the on-disk envelope used by Export/Import.
type ExportFile struct {
	Format      string       `json:"format"`
	Version     int          `json:"version"`
	GeneratedAt time.Time    `json:"generated_at"`
	Manifest    Manifest     `json:"manifest"`
	Items       []Provenance `json:"items"`
}

// Export writes records and their manifest to path atomically. Existing files
// are replaced only after the new one is fully written and synced.
func Export(path string, items []Provenance, now time.Time) error {
	env := ExportFile{Format: ProvenanceFormat, Version: ProvenanceVersion,
		GeneratedAt: now.UTC(), Manifest: BuildManifest(items, now), Items: items}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if int64(len(b)) > MaxExportBytes {
		return fmt.Errorf("evidence export exceeds %d bytes", MaxExportBytes)
	}
	if err := os.MkdirAll(filepath.Dir(path), fsutil.DirMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".evidence-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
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
	if err := os.Chmod(tmpName, fsutil.FileMode); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Import reads an export and verifies its manifest. Corrupted oversized or
// unsupported files are rejected before any data is returned.
func Import(path string) ([]Provenance, Manifest, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, Manifest{}, err
	}
	if info.Size() > MaxExportBytes {
		return nil, Manifest{}, fmt.Errorf("evidence file exceeds %d bytes", MaxExportBytes)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, Manifest{}, err
	}
	return decodeExport(b)
}

// decodeExport parses and verifies an in-memory export. It is shared by Import
// and the fuzz target so both exercise exactly the same validation path.
func decodeExport(b []byte) ([]Provenance, Manifest, error) {
	var env ExportFile
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, Manifest{}, fmt.Errorf("malformed evidence export: %w", err)
	}
	if env.Format != ProvenanceFormat || env.Version != ProvenanceVersion {
		return nil, Manifest{}, fmt.Errorf("unsupported evidence export format/version")
	}
	res := env.Manifest.Verify(env.Items)
	if !res.Clean() {
		return nil, Manifest{}, fmt.Errorf("evidence export failed verification: %s", strings.Join(res.Reasons, "; "))
	}
	return env.Items, env.Manifest, nil
}

// ConflictValue is one source's reported value in a disagreement.
type ConflictValue struct {
	Source     string    `json:"source"`
	Value      string    `json:"value"`
	EvidenceID string    `json:"evidence_id,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitempty"`
}

// Conflict records two or more different values for the same subject and
// category reported by different sources.
type Conflict struct {
	ID         string          `json:"id"`
	Subject    string          `json:"subject"`
	Category   string          `json:"category"`
	Values     []ConflictValue `json:"values"`
	Reason     string          `json:"reason"`
	Confidence string          `json:"confidence"`
}

// DetectConflicts groups records by subject/category and reports differing
// normalized values from distinct sources. Repeated copies of one source are
// not treated as corroboration.
func DetectConflicts(items []Provenance) []Conflict {
	type key struct{ subject, category string }
	groups := map[key][]Provenance{}
	var order []key
	for _, p := range items {
		if p.Subject == "" || p.Category == "" || p.NormalizedValue == "" {
			continue
		}
		k := key{strings.ToLower(p.Subject), strings.ToLower(p.Category)}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], p)
	}
	var out []Conflict
	for _, k := range order {
		seen := map[string]bool{}
		values := make([]ConflictValue, 0)
		for _, p := range groups[k] {
			source := strings.ToLower(p.SourceName)
			vkey := source + "\x00" + p.NormalizedValue
			if seen[vkey] {
				continue
			}
			seen[vkey] = true
			values = append(values, ConflictValue{Source: p.SourceName, Value: p.NormalizedValue,
				EvidenceID: p.ID, ObservedAt: p.ObservedAt})
		}
		distinct := map[string]bool{}
		sources := map[string]bool{}
		for _, v := range values {
			distinct[v.Value] = true
			sources[strings.ToLower(v.Source)] = true
		}
		if len(distinct) < 2 || len(sources) < 2 {
			continue
		}
		sort.Slice(values, func(i, j int) bool {
			if values[i].Source != values[j].Source {
				return values[i].Source < values[j].Source
			}
			return values[i].Value < values[j].Value
		})
		out = append(out, Conflict{ID: fmt.Sprintf("C-%03d", len(out)+1), Subject: k.subject,
			Category: k.category, Values: values,
			Reason:     "sources disagree about the normalized value for this subject; neither source is declared correct",
			Confidence: "low"})
	}
	return out
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// QualityWeights documents the scoring model. The sum is 1.0.
var QualityWeights = map[string]float64{
	"source reliability":  0.15,
	"collection status":   0.15,
	"timestamp quality":   0.10,
	"completeness":        0.15,
	"independent sources": 0.15,
	"freshness":           0.10,
	"consistency":         0.10,
	"missing information": 0.10,
}

// EvaluateQuality produces an explainable heuristic quality assessment. Every
// dimension has a reason; the overall score is a weighted average, never a
// claim that the underlying information is true.
func EvaluateQuality(items []Provenance, p Provenance, now time.Time) QualityReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	add := func(dims *[]QualityDimension, name string, score float64, reason string) {
		*dims = append(*dims, QualityDimension{Name: name, Score: round2(clamp01(score)),
			Weight: QualityWeights[name], Reason: reason})
	}
	var dims []QualityDimension

	statusScore := 0.0
	statusReason := "collection status is unknown"
	switch p.Status {
	case StatusCollected:
		statusScore, statusReason = 1, "source reported a successful collection"
	case StatusPartial:
		statusScore, statusReason = 0.6, "source returned data but marked the collection partial"
	case StatusFailed:
		statusScore, statusReason = 0, "source failed; absence of data is not a negative finding"
	case StatusUnavailable:
		statusScore, statusReason = 0, "source was unavailable"
	case StatusNotAttempted:
		statusScore, statusReason = 0, "collection was not attempted"
	}
	add(&dims, "collection status", statusScore, statusReason)

	sourceScore := 0.5
	sourceReason := "source reliability is unknown (no success history in this record)"
	if p.SourceName != "" {
		sourceScore = 0.7
		sourceReason = "a named source is present; no independent reliability history is available here"
	}
	if strings.Contains(strings.ToLower(p.Metadata["note"]), "cache") || p.Metadata["cached"] == "true" {
		sourceScore = 0.6
		sourceReason = "record was served from a local cache, not a fresh source response"
	}
	add(&dims, "source reliability", sourceScore, sourceReason)

	tsScore, tsReason := 0.0, "no usable timestamps"
	if !p.CollectedAt.IsZero() {
		tsScore, tsReason = 0.7, "collection timestamp is present"
		if !p.ObservedAt.IsZero() {
			if p.ObservedAt.After(p.CollectedAt.Add(time.Second)) {
				tsScore, tsReason = 0.5, "observation timestamp is later than collection time and may be inaccurate"
			} else {
				tsScore, tsReason = 1, "both observation and collection timestamps are present and ordered"
			}
		}
	}
	add(&dims, "timestamp quality", tsScore, tsReason)

	compScore, compReason := 0.0, "original and normalized values are missing"
	if p.OriginalValue != "" {
		compScore, compReason = 0.5, "original value present; normalized value missing"
	}
	if p.NormalizedValue != "" {
		compScore = 0.7
		compReason = "normalized value present; original value missing"
	}
	if p.OriginalValue != "" && p.NormalizedValue != "" {
		compScore, compReason = 1, "both original and normalized values are present"
	}
	add(&dims, "completeness", compScore, compReason)

	// Independent corroboration: distinct sources that reported the same
	// normalized value for the same subject. Copies from one source are ignored.
	peerSources := map[string]bool{}
	for _, other := range items {
		if other.ID == p.ID || other.Subject != p.Subject || other.Category != p.Category {
			continue
		}
		if other.NormalizedValue == "" || other.NormalizedValue != p.NormalizedValue {
			continue
		}
		if strings.EqualFold(other.SourceName, p.SourceName) {
			continue
		}
		peerSources[strings.ToLower(other.SourceName)] = true
	}
	n := len(peerSources)
	corrScore, corrReason := 0.0, "no independent source reported the same value"
	if n == 1 {
		corrScore, corrReason = 0.5, "one independent source reported the same value"
	} else if n >= 2 {
		corrScore, corrReason = 1, fmt.Sprintf("%d independent sources reported the same value", n)
	}
	add(&dims, "independent sources", corrScore, corrReason)

	freshScore, freshReason := 0.0, "no collection timestamp; freshness unknown"
	if !p.CollectedAt.IsZero() {
		age := now.Sub(p.CollectedAt)
		switch {
		case age < 0:
			freshScore, freshReason = 0.4, "collection timestamp is in the future"
		case age <= 7*24*time.Hour:
			freshScore, freshReason = 1, "observation is at most 7 days old"
		case age <= 30*24*time.Hour:
			freshScore, freshReason = 0.7, "observation is at most 30 days old"
		case age <= 90*24*time.Hour:
			freshScore, freshReason = 0.4, "observation is at most 90 days old"
		default:
			freshScore, freshReason = 0.1, "observation is more than 90 days old"
		}
	}
	add(&dims, "freshness", freshScore, freshReason)

	conflicts := DetectConflicts(items)
	conflictCount := 0
	for _, c := range conflicts {
		if c.Subject == strings.ToLower(p.Subject) && c.Category == strings.ToLower(p.Category) {
			conflictCount++
		}
	}
	consScore, consReason := 1.0, "no conflicting values found for this subject and category"
	if conflictCount > 0 {
		consScore, consReason = 0.3, fmt.Sprintf("%d conflict(s) exist for this subject and category", conflictCount)
	}
	add(&dims, "consistency", consScore, consReason)

	missing := 0
	for _, field := range []string{p.SourceName, p.Method, p.NormalizedValue, p.Reference} {
		if field == "" {
			missing++
		}
	}
	missScore := clamp01(1 - float64(missing)/4)
	missReason := "source, method, value and reference are all present"
	if missing > 0 {
		missReason = fmt.Sprintf("%d of 4 provenance fields are missing", missing)
	}
	add(&dims, "missing information", missScore, missReason)

	total := 0.0
	for _, d := range dims {
		total += d.Score * d.Weight
	}
	q := QualityReport{Overall: round2(clamp01(total)), Dimensions: dims,
		IndependentSources: n, ConflictCount: conflictCount,
		Explanation: fmt.Sprintf("Heuristic quality %.2f from %d weighted dimensions; independent sources=%d, conflicts=%d. This is not a claim of truth.",
			round2(clamp01(total)), len(dims), n, conflictCount)}
	return q
}

// WithQuality returns a copy with a freshly evaluated quality report.
func (p Provenance) WithQuality(items []Provenance, now time.Time) Provenance {
	p.Quality = func() *QualityReport { q := EvaluateQuality(items, p, now); return &q }()
	return p
}

// FromSnapshot builds provenance for every stored evidence record and adds a
// derived, explicitly marked finding record for each finding that references
// evidence. Findings without evidence remain standalone with status "unknown";
// no evidence is invented to make a chain look complete.
func FromSnapshot(snap *model.Snapshot) []Provenance {
	if snap == nil {
		return nil
	}
	items := make([]Provenance, 0, len(snap.Evidence)+len(snap.Findings))
	byID := make(map[string]Provenance, len(snap.Evidence))
	for _, e := range snap.Evidence {
		p := FromEvidence(e)
		items = append(items, p)
		byID[p.ID] = p
	}
	for i, f := range snap.Findings {
		id := fmt.Sprintf("F-%04d", i+1)
		var parent Provenance
		for _, evID := range f.Evidence {
			if p, ok := byID[evID]; ok {
				parent = p
				break
			}
		}
		if parent.ID != "" {
			spec := DeriveSpec{ID: id, Class: ClassFinding, Category: f.Category,
				Subject: f.Asset, Confidence: f.Confidence, FindingIDs: []string{f.ID},
				OriginalValue: f.Title, NormalizedValue: strings.ToLower(strings.TrimSpace(f.Title)),
				Transformation: Transformation{Kind: "infer",
					Description: "finding from " + f.Category + " supported by " + parent.ID}}
			items = append(items, Derive(parent, spec))
			continue
		}
		p := Provenance{Version: ProvenanceVersion, ID: id, Class: ClassFinding,
			Category: f.Category, Subject: f.Asset, Confidence: f.Confidence,
			FindingIDs: []string{f.ID}, OriginalValue: f.Title,
			NormalizedValue: strings.ToLower(strings.TrimSpace(f.Title)),
			Status:          StatusUnknown, Metadata: map[string]string{"note": "finding has no referenced evidence"}}
		items = append(items, p.WithHash())
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items
}

// Summarize renders a compact, deterministic textual overview of a set of
// provenance records. It is used by CLI output; no data is inferred.
func Summarize(items []Provenance) string {
	var classes, sources map[string]int
	classes = map[string]int{}
	sources = map[string]int{}
	withHash, failed := 0, 0
	for _, p := range items {
		classes[string(p.Class)]++
		if p.SourceName != "" {
			sources[p.SourceName]++
		}
		if p.IntegrityHash != "" {
			withHash++
		}
		if p.Status == StatusFailed || p.Status == StatusUnavailable {
			failed++
		}
	}
	classKeys := make([]string, 0, len(classes))
	for k := range classes {
		classKeys = append(classKeys, k)
	}
	sort.Strings(classKeys)
	sourceKeys := make([]string, 0, len(sources))
	for k := range sources {
		sourceKeys = append(sourceKeys, k)
	}
	sort.Strings(sourceKeys)
	var b strings.Builder
	fmt.Fprintf(&b, "records=%d hashed=%d failed_or_unavailable=%d\n", len(items), withHash, failed)
	for _, k := range classKeys {
		fmt.Fprintf(&b, "  class %s: %d\n", k, classes[k])
	}
	for _, k := range sourceKeys {
		fmt.Fprintf(&b, "  source %s: %d\n", k, sources[k])
	}
	return b.String()
}
