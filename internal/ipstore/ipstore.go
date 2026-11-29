// Package ipstore persists standalone IP investigations in OSINTMap's central
// data directory. It is intentionally small: one folder per scan, full
// machine-readable evidence, a human-readable summary and a SHA-256 manifest.
// No result is ever overwritten and no format is invented that the application
// does not already support.
package ipstore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/fsutil"
	"osintmap/internal/ipintel"
	"osintmap/internal/model"
	"osintmap/internal/product"
)

// Scan is the persisted record for one IP investigation.
type Scan struct {
	// --- scan metadata ---
	ID        string    `json:"id"`         // unique, collision-resistant scan identifier
	Type      string    `json:"type"`       // always "ip"
	Target    string    `json:"target"`     // the IP address that was investigated
	Status    string    `json:"status"`     // completed | incomplete | failed
	CreatedAt time.Time `json:"created_at"` // when this scan record was written (UTC)
	Version   string    `json:"version"`    // application version that produced it

	// --- the actual, unmodified collection result ---
	Observation ipintel.Observation `json:"observation"`
}

// Save writes one IP scan beneath <dataDir>/scans/ip/<scanID>/ and returns the
// folder and its identifier. Files are written atomically and an existing
// folder is never reused, so interruptions and reruns stay distinguishable.
func Save(dataDir string, obs ipintel.Observation) (string, string, error) {
	if dataDir == "" {
		return "", "", fmt.Errorf("ip scan storage: data directory is not configured")
	}
	root := filepath.Join(dataDir, "scans", "ip")
	if err := os.MkdirAll(root, fsutil.DirMode); err != nil {
		return "", "", fmt.Errorf("ip scan storage: create %s: %w", root, err)
	}

	now := time.Now().UTC()
	status := "completed"
	if obs.Classification.Version == "invalid" {
		status = "failed"
	} else if len(obs.Warnings) > 0 || obs.PTRStatus == "error" || obs.PTRStatus == "not-attempted" {
		status = "incomplete"
	}

	scan := Scan{
		ID:          newID(now),
		Type:        "ip",
		Target:      obs.IP,
		Status:      status,
		CreatedAt:   now,
		Version:     product.Full,
		Observation: obs,
	}

	dir, err := exclusiveDir(root, scan.ID)
	if err != nil {
		return "", "", fmt.Errorf("ip scan storage: %w", err)
	}

	scanJSON, err := marshalJSON(scan)
	if err != nil {
		return "", scan.ID, fmt.Errorf("ip scan storage: encode scan: %w", err)
	}
	evidenceJSON, err := marshalJSON(evidencePayload(scan))
	if err != nil {
		return "", scan.ID, fmt.Errorf("ip scan storage: encode evidence: %w", err)
	}
	files := []struct {
		name string
		data []byte
	}{
		{"scan.json", scanJSON},
		{"evidence.json", evidenceJSON},
		{"scan.txt", []byte(renderTXT(scan))},
	}
	for _, f := range files {
		if err := writeAtomic(filepath.Join(dir, f.name), f.data); err != nil {
			// Leave the partial folder in place with its real status: it is a
			// failed/interrupted scan and must never be reported as saved.
			return dir, scan.ID, fmt.Errorf("ip scan storage: write %s: %w", f.name, err)
		}
	}
	if err := evidence.WriteSums(dir); err != nil {
		return dir, scan.ID, fmt.Errorf("ip scan storage: integrity manifest: %w", err)
	}
	return dir, scan.ID, nil
}

// evidenceDoc is the machine-readable evidence record kept with the scan.
// Full SHA-256 digests are preserved; a truncated prefix is display-only.
type evidenceDoc struct {
	ScanID  string           `json:"scan_id"`
	Target  string           `json:"target"`
	Records []model.Evidence `json:"records"`
}

func evidencePayload(s Scan) evidenceDoc {
	records := s.Observation.Evidence
	if records == nil {
		records = []model.Evidence{}
	}
	return evidenceDoc{ScanID: s.ID, Target: s.Target, Records: records}
}

// marshalJSON never panics in library code: a caller-supplied value that
// cannot be encoded is returned as an error and propagated to Save.
func marshalJSON(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("ipscan: marshal: %w", err)
	}
	return append(b, '\n'), nil
}

func renderTXT(s Scan) string {
	o := s.Observation
	var b strings.Builder
	fmt.Fprintf(&b, "OSINTMAP IP INVESTIGATION\n")
	fmt.Fprintf(&b, "Scan ID:     %s\n", s.ID)
	fmt.Fprintf(&b, "Type:        %s\n", s.Type)
	fmt.Fprintf(&b, "Target:      %s\n", s.Target)
	fmt.Fprintf(&b, "Status:      %s\n", s.Status)
	fmt.Fprintf(&b, "Created:     %s\n", s.CreatedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "Version:     %s\n", s.Version)
	fmt.Fprintf(&b, "Collected:   %s\n", o.CollectedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "Source:      %s\n", o.Source)
	fmt.Fprintf(&b, "Classification: %s %s (globally routable: %t)\n", o.Classification.Version, o.Classification.Category, o.Classification.GloballyOK)
	fmt.Fprintf(&b, "  %s\n", o.Classification.Explanation)
	fmt.Fprintf(&b, "PTR status:  %s\n", o.PTRStatus)
	for _, p := range o.PTR {
		fmt.Fprintf(&b, "  PTR: %s\n", p)
	}
	if n := o.Network; n != nil {
		fmt.Fprintf(&b, "Network:     %s %s %s %s [source %s]\n", n.Prefix, n.Name, n.Country, n.RIR, n.Source)
	}
	if a := o.ASN; a != nil {
		fmt.Fprintf(&b, "ASN:         %s %s %s [source %s]\n", a.Number, a.Name, a.Country, a.Source)
	}
	for _, w := range o.Warnings {
		fmt.Fprintf(&b, "Warning:     %s\n", w)
	}
	for _, l := range o.Limitations {
		fmt.Fprintf(&b, "Limitation:  %s\n", l)
	}
	fmt.Fprintf(&b, "Evidence records: %d (full SHA-256 digests in scan.json / evidence.json)\n", len(o.Evidence))
	fmt.Fprintf(&b, "Verify:      osintmap verify %q\n", ".")
	return b.String()
}

// newID is time-ordered and collision-resistant: a UTC timestamp plus 8 bytes
// from crypto/rand. The exclusive directory creation below is the final guard.
func newID(t time.Time) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is exceptional; include a monotonic counter so a
		// scan still gets a unique ID rather than silently overwriting one.
		return fmt.Sprintf("ip-%s-%d", t.Format("20060102T150405Z"), t.UnixNano())
	}
	return "ip-" + t.Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

func exclusiveDir(root, id string) (string, error) {
	for n := 1; n <= 1000; n++ {
		name := id
		if n > 1 {
			name = fmt.Sprintf("%s-%d", id, n)
		}
		dir := filepath.Join(root, name)
		err := os.Mkdir(dir, fsutil.DirMode)
		if err == nil {
			return dir, nil
		}
		if os.IsExist(err) {
			continue
		}
		return "", err
	}
	return "", fmt.Errorf("could not allocate a unique scan folder after 1000 attempts")
}

// writeAtomic publishes data only after the whole file is on disk. A crash
// cannot leave a half-written scan that looks successfully saved.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".scan-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(fsutil.FileMode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
