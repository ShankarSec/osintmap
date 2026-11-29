package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"

	"osintmap/internal/fsutil"
)

type custodyFile struct {
	Events []CustodyEvent `json:"events"`
}

type artifactFile struct {
	Artifacts []ArtifactRecord `json:"artifacts"`
}

// ReadCustody loads a custody chain from a case folder without mutating it.
func ReadCustody(dir string) ([]CustodyEvent, error) {
	b, err := os.ReadFile(filepath.Join(dir, "custody.json"))
	if err != nil {
		return nil, err
	}
	var f custodyFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, &PreservationError{"corrupted custody.json: " + err.Error()}
	}
	return f.Events, nil
}

// ReadArtifacts loads the recorded artifact registry from a case folder.
func ReadArtifacts(dir string) ([]ArtifactRecord, error) {
	b, err := os.ReadFile(filepath.Join(dir, "artifacts.json"))
	if err != nil {
		return nil, err
	}
	var f artifactFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, &PreservationError{"corrupted artifacts.json: " + err.Error()}
	}
	return f.Artifacts, nil
}

// WriteIntegrityReport writes verification.json into an inspected folder.
func WriteIntegrityReport(dir string, r *IntegrityReport) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "verification.json"), append(b, '\n'), fsutil.FileMode)
}

// ExportCustody writes an immutable copy of the chain and registry to a chosen
// path. It is additive: it does not alter the case folder.
func ExportCustody(path string, chain *CustodyChain, registry *ArtifactRegistry) error {
	if chain == nil || registry == nil {
		return &PreservationError{"chain and registry are required"}
	}
	b, err := json.MarshalIndent(struct {
		Version   int              `json:"version"`
		Events    []CustodyEvent   `json:"events"`
		Artifacts []ArtifactRecord `json:"artifacts"`
	}{Version: 1, Events: chain.Events(), Artifacts: SortedArtifacts(registry.List())}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), fsutil.FileMode)
}
