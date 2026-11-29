// Package registry is OSINTMAP's centralized report history.
//
// Every discovered scan is registered under reports/historical/ with a stable
// UUID, a SHA-256 fingerprint of its snapshot, its timestamp, report type,
// target, risk score and confidence. The registry is append-only JSONL: a new
// scan adds a line, an existing scan is recognised by its fingerprint and is
// never rewritten. All report metadata stays inside OSINTMAP.
package registry

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"osintmap/internal/fsutil"
	"osintmap/internal/model"
	"osintmap/internal/product"
)

// Record is the canonical metadata entry for one stored report.
type Record struct {
	UUID         string `json:"uuid"`
	Fingerprint  string `json:"fingerprint"`
	Timestamp    string `json:"timestamp"`
	ReportType   string `json:"report_type"`
	Target       string `json:"target"`
	RiskScore    int    `json:"risk_score"`
	Confidence   string `json:"confidence"`
	ScanID       string `json:"scan_id,omitempty"`
	Domain       string `json:"domain"`
	Level        string `json:"level"`
	Assets       int    `json:"assets"`
	Findings     int    `json:"findings"`
	Evidence     int    `json:"evidence"`
	Title        string `json:"title,omitempty"`
	RegisteredAt string `json:"registered_at"`
	Generator    string `json:"generator"`
}

// Input describes a scan that should be present in the registry.
type Input struct {
	ScanID       string
	Target       string
	ReportType   string
	Timestamp    string
	SnapshotPath string
	Fingerprint  string
	RiskScore    int
	Confidence   string
	Level        string
	Assets       int
	Findings     int
	Evidence     int
	Title        string
}

var mu sync.Mutex

// IndexPath returns the append-only registry location for a reports root.
func IndexPath(reportsDir string) string {
	return filepath.Join(reportsDir, "historical", "report-index.jsonl")
}

// Fingerprint returns the SHA-256 of a file's bytes.
func Fingerprint(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// UUIDForFingerprint returns the deterministic UUID used for a report
// fingerprint. It lets callers identify a record before it is registered.
func UUIDForFingerprint(fp string) string { return stableUUID(fp) }

// stableUUID derives a deterministic UUID from a fingerprint so the same scan
// always has the same identity without needing a second persisted value.
func stableUUID(seed string) string {
	sum := sha256.Sum256([]byte(product.Name + ":report:" + seed))
	h := hex.EncodeToString(sum[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Load reads the registry. A missing index is an empty history, not an error.
func Load(reportsDir string) ([]Record, error) {
	mu.Lock()
	defer mu.Unlock()
	return loadLocked(reportsDir)
}

func loadLocked(reportsDir string) ([]Record, error) {
	b, err := os.ReadFile(IndexPath(reportsDir))
	if err != nil {
		if os.IsNotExist(err) {
			return []Record{}, nil
		}
		return nil, err
	}
	out := []Record{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var r Record
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

// Ensure registers every input whose fingerprint is not yet known. It is safe
// to call repeatedly (the UI calls it whenever it lists reports) and is the
// "every scan automatically registers in report history" guarantee.
func Ensure(reportsDir string, inputs []Input) (int, error) {
	mu.Lock()
	defer mu.Unlock()

	existing, err := loadLocked(reportsDir)
	if err != nil {
		return 0, err
	}
	known := make(map[string]bool, len(existing))
	for _, r := range existing {
		known[r.Fingerprint] = true
	}

	path := IndexPath(reportsDir)
	if err := os.MkdirAll(filepath.Dir(path), fsutil.DirMode); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fsutil.FileMode)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	bw := bufio.NewWriter(f)
	added := 0
	now := time.Now().UTC().Format(time.RFC3339)
	for _, in := range inputs {
		fp := in.Fingerprint
		if fp == "" && in.SnapshotPath != "" {
			fp, err = Fingerprint(in.SnapshotPath)
			if err != nil {
				continue
			}
		}
		if fp == "" || known[fp] {
			continue
		}
		rt := in.ReportType
		if rt == "" {
			rt = "attack-surface"
		}
		r := Record{
			UUID: stableUUID(fp), Fingerprint: fp, Timestamp: in.Timestamp,
			ReportType: rt, Target: in.Target, RiskScore: in.RiskScore,
			Confidence: in.Confidence, ScanID: in.ScanID, Domain: in.Target,
			Level: in.Level, Assets: in.Assets, Findings: in.Findings,
			Evidence: in.Evidence, Title: in.Title, RegisteredAt: now,
			Generator: product.Full,
		}
		b, jerr := json.Marshal(r)
		if jerr != nil {
			continue
		}
		if _, werr := fmt.Fprintln(bw, string(b)); werr != nil {
			return added, werr
		}
		known[fp] = true
		added++
	}
	if err := bw.Flush(); err != nil {
		return added, err
	}
	return added, f.Sync()
}

// FromSnapshot builds registry input from a stored snapshot.
func FromSnapshot(snap *model.Snapshot, scanID, path string) Input {
	fp, _ := Fingerprint(path)
	level := ""
	score := 0
	if snap.Risk != nil {
		level = snap.Risk.Level
		score = snap.Risk.Overall
	}
	confidence := "moderate"
	if len(snap.Evidence) > 0 && len(snap.Sources) > 0 {
		failed, partial := 0, 0
		for _, s := range snap.Sources {
			if s.Error != "" {
				failed++
			} else if s.Partial {
				partial++
			}
		}
		switch {
		case failed == 0 && partial == 0:
			confidence = "high"
		case partial > 0 && failed == 0:
			// Partial collection is not full collection: never claim high.
			confidence = "moderate"
		case (failed+partial)*2 >= len(snap.Sources):
			confidence = "low"
		}
	}
	title := "Attack surface assessment"
	if snap.Domain != "" {
		title = "Attack surface assessment · " + snap.Domain
	}
	return Input{
		ScanID: scanID, Target: snap.Domain, ReportType: "attack-surface",
		Timestamp: snap.StartedAt.UTC().Format(time.RFC3339), SnapshotPath: path,
		Fingerprint: fp, RiskScore: score, Confidence: confidence, Level: level,
		Assets: len(snap.Assets), Findings: len(snap.Findings), Evidence: len(snap.Evidence),
		Title: title,
	}
}
