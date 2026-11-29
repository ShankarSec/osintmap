package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"osintmap/internal/fsutil"
)

// Manager ties the artifact registry and custody chain together. It is the
// single entry point for preserving investigation outputs.
type Manager struct {
	Registry *ArtifactRegistry
	Chain    *CustodyChain
	Owner    string
}

func NewManager(owner string) *Manager {
	return &Manager{Registry: NewArtifactRegistry(), Chain: NewCustodyChain(), Owner: owner}
}

// Record stores an artifact and appends one custody event in the same call, so
// a hash can never be recorded without an audit trail.
func (m *Manager) Record(a ArtifactRecord, user, action, reason, operation string) (CustodyEvent, error) {
	if a.Owner == "" {
		a.Owner = m.Owner
	}
	if a.ID == "" {
		h := HashString(a.CaseID + "|" + string(a.Kind) + "|" + a.Path)
		a.ID = "A-" + h[:12]
	}
	stored, err := m.Registry.Add(a)
	if err != nil {
		return CustodyEvent{}, err
	}
	return m.Chain.Append(CustodyEvent{
		Timestamp: time.Now().UTC(), User: user, Action: action,
		ArtifactID: stored.ID, ArtifactHash: stored.SHA256,
		CaseID: stored.CaseID, Reason: reason, Operation: operation,
	}), nil
}

// CaseBundle is the set of artifacts required by the case folder structure.
// Attachment bytes are never supplied: only metadata is preserved.
type CaseBundle struct {
	CaseID        string
	Email         []byte
	Headers       []byte
	Attachments   []ArtifactRecord
	Evidence      any
	Analysis      any
	IOCs          any
	Relationships any
	Campaign      any
	Story         any
	ReportHTML    []byte
	ReportPDF     []byte
	Owner         string
	User          string
}

// CaseFiles is the canonical relative filename layout of a preserved case.
var CaseFiles = map[ArtifactKind]string{
	KindEmail:    "email.eml",
	KindHeaders:  "headers.txt",
	KindIOC:      "iocs.json",
	KindRelation: "relationships.json",
	KindCampaign: "campaign.json",
}

// WriteBundle writes a case folder, registers every artifact and seals the
// folder with SHA256SUMS.txt. Files are private to the current user.
func (m *Manager) WriteBundle(dir string, b CaseBundle) error {
	if b.CaseID == "" {
		return &PreservationError{"case ID is required"}
	}
	if err := os.MkdirAll(filepath.Join(dir, "attachments"), fsutil.DirMode); err != nil {
		return err
	}
	owner := b.Owner
	if owner == "" {
		owner = m.Owner
	}
	user := b.User
	if user == "" {
		user = owner
	}
	write := func(kind ArtifactKind, rel string, data []byte) error {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.WriteFile(path, data, fsutil.FileMode); err != nil {
			return err
		}
		h, size, err := HashFile(path)
		if err != nil {
			return err
		}
		_, err = m.Record(ArtifactRecord{
			CaseID: b.CaseID, Kind: kind, Path: rel, SHA256: h, Size: size, Owner: owner,
		}, user, "create", "case bundle written", "preserve")
		return err
	}
	writeJSON := func(kind ArtifactKind, rel string, v any) error {
		if v == nil {
			return nil
		}
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return write(kind, rel, append(data, '\n'))
	}

	if err := write(KindEmail, "email.eml", b.Email); err != nil {
		return err
	}
	if err := write(KindHeaders, "headers.txt", b.Headers); err != nil {
		return err
	}
	if err := writeJSON(KindEvidence, "evidence.json", b.Evidence); err != nil {
		return err
	}
	if err := writeJSON(KindAssessment, "analysis.json", b.Analysis); err != nil {
		return err
	}
	if err := writeJSON(KindIOC, "iocs.json", b.IOCs); err != nil {
		return err
	}
	if err := writeJSON(KindRelation, "relationships.json", b.Relationships); err != nil {
		return err
	}
	if err := writeJSON(KindCampaign, "campaign.json", b.Campaign); err != nil {
		return err
	}
	if err := writeJSON(KindExport, "story.json", b.Story); err != nil {
		return err
	}
	if err := write(KindReport, "report.html", b.ReportHTML); err != nil {
		return err
	}
	if err := write(KindReport, "report.pdf", b.ReportPDF); err != nil {
		return err
	}
	// Attachment index: names and hashes only, never content.
	if err := writeJSON(KindAttachment, "attachments/index.json", SortedArtifacts(b.Attachments)); err != nil {
		return err
	}

	// Custody is written before the sums file so the chain itself is sealed.
	if err := writeCustody(dir, m); err != nil {
		return err
	}
	return WriteSums(dir)
}

func writeCustody(dir string, m *Manager) error {
	data, err := json.MarshalIndent(struct {
		Events []CustodyEvent `json:"events"`
	}{Events: m.Chain.Events()}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "custody.json"), append(data, '\n'), fsutil.FileMode); err != nil {
		return err
	}
	artifacts, err := json.MarshalIndent(struct {
		Artifacts []ArtifactRecord `json:"artifacts"`
	}{Artifacts: SortedArtifacts(m.Registry.List())}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "artifacts.json"), append(artifacts, '\n'), fsutil.FileMode)
}
