package evidence

import (
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ArtifactKind names a preserved investigation artifact. The vocabulary is
// fixed so a verifier can check every expected case-file slot.
type ArtifactKind string

const (
	KindEmail      ArtifactKind = "email"
	KindHeaders    ArtifactKind = "headers"
	KindAttachment ArtifactKind = "attachment"
	KindEvidence   ArtifactKind = "evidence"
	KindIOC        ArtifactKind = "iocs"
	KindAssessment ArtifactKind = "risk_assessment"
	KindCampaign   ArtifactKind = "campaign"
	KindRelation   ArtifactKind = "relationship"
	KindReport     ArtifactKind = "report"
	KindExport     ArtifactKind = "export"
)

// ArtifactRecord is one tracked artifact. Raw bytes are never stored in the
// registry: only the path, its SHA-256 and ownership metadata.
type ArtifactRecord struct {
	ID        string       `json:"id"`
	CaseID    string       `json:"case_id"`
	Kind      ArtifactKind `json:"kind"`
	Path      string       `json:"path"` // relative to the case folder, forward slashes
	SHA256    string       `json:"sha256"`
	Size      int64        `json:"size"`
	Owner     string       `json:"owner,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	Note      string       `json:"note,omitempty"`
}

// ArtifactRegistry is a thread-safe, append-only catalogue of artifacts.
type ArtifactRegistry struct {
	mu    sync.Mutex
	items map[string]ArtifactRecord
	order []string
}

func NewArtifactRegistry() *ArtifactRegistry {
	return &ArtifactRegistry{items: map[string]ArtifactRecord{}}
}

// Add records an artifact. A duplicate ID is never silently overwritten.
func (r *ArtifactRegistry) Add(a ArtifactRecord) (ArtifactRecord, error) {
	if a.ID == "" || a.Path == "" || !safeRel(a.Path) {
		return a, &PreservationError{"artifact needs an ID and a safe relative path"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.items[a.ID]; exists {
		return a, &PreservationError{"duplicate artifact ID " + a.ID}
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	r.items[a.ID] = a
	r.order = append(r.order, a.ID)
	return a, nil
}

// Get returns a copy of one artifact.
func (r *ArtifactRegistry) Get(id string) (ArtifactRecord, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.items[id]
	return a, ok
}

// List returns artifacts in insertion order.
func (r *ArtifactRegistry) List() []ArtifactRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ArtifactRecord, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.items[id])
	}
	return out
}

// ByCase returns all artifacts belonging to one case.
func (r *ArtifactRegistry) ByCase(caseID string) []ArtifactRecord {
	var out []ArtifactRecord
	for _, a := range r.List() {
		if a.CaseID == caseID {
			out = append(out, a)
		}
	}
	return out
}

// HashFile streams a file through SHA-256 without loading it into memory.
func HashFile(path string) (string, int64, error) {
	h, err := FileHash(path)
	if err != nil {
		return "", 0, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	return h, fi.Size(), nil
}

// PreservationError is a typed error for evidence-preservation failures.
type PreservationError struct{ Msg string }

func (e *PreservationError) Error() string { return e.Msg }

// SortedArtifacts orders artifacts by path for deterministic manifests.
func SortedArtifacts(in []ArtifactRecord) []ArtifactRecord {
	out := append([]ArtifactRecord(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// NormalisePath converts a relative path to the portable forward-slash form.
func NormalisePath(p string) string {
	return strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
}
