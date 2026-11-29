// Package repro implements Phase 10: versioned, secret-redacted investigation
// manifests, explicit reproducibility modes, comparison and verification.
// A new live collection is never described as an exact replay.
package repro

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"osintmap/internal/config"
	"osintmap/internal/fsutil"
	"osintmap/internal/model"
)

const (
	ManifestVersion = 1
	ManifestFormat  = "osintmap-investigation-manifest"
	AnalysisVersion = "1.0-phase5-11"
	ScoringVersion  = "1.0-phase9"
	ReportVersion   = "1.0-phase11"
)

// SourceState records source availability at collection time.
type SourceState struct {
	Name        string    `json:"name"`
	Status      string    `json:"status"` // ok | partial | failed | unavailable | not-attempted
	Error       string    `json:"error,omitempty"`
	LastSuccess time.Time `json:"last_success,omitempty"`
}

// EvidenceRef is a stable reference plus the hash used to verify it.
type EvidenceRef struct {
	ID          string `json:"id"`
	Hash        string `json:"hash"`
	ContentHash string `json:"content_hash,omitempty"`
}

// Manifest describes how an investigation was produced. It never contains
// secrets: API key values are replaced with a redaction marker.
type Manifest struct {
	Version          int               `json:"version"`
	Format           string            `json:"format"`
	ToolVersion      string            `json:"tool_version"`
	GoVersion        string            `json:"go_version,omitempty"`
	OS               string            `json:"os,omitempty"`
	Arch             string            `json:"arch,omitempty"`
	GeneratedAt      time.Time         `json:"generated_at"`
	Target           string            `json:"target"`
	ScanID           string            `json:"scan_id,omitempty"`
	Options          map[string]string `json:"options,omitempty"`
	EnabledProviders []string          `json:"enabled_providers,omitempty"`
	CollectionStart  time.Time         `json:"collection_start"`
	CollectionEnd    time.Time         `json:"collection_end"`
	SourceStatus     []SourceState     `json:"source_status"`
	EvidenceRefs     []EvidenceRef     `json:"evidence_refs"`
	ConfigSnapshot   map[string]string `json:"config_snapshot,omitempty"`
	AnalysisVersion  string            `json:"analysis_version"`
	ScoringVersion   string            `json:"scoring_version"`
	ReportVersion    string            `json:"report_version"`
	IntegrityHash    string            `json:"integrity_hash,omitempty"`
}

// core builds a fixed representation for hashing. Maps are emitted by
// encoding/json in sorted key order, so the hash is deterministic.
func (m Manifest) core() any {
	return struct {
		Version          int               `json:"version"`
		Format           string            `json:"format"`
		ToolVersion      string            `json:"tool_version"`
		GoVersion        string            `json:"go_version"`
		OS               string            `json:"os"`
		Arch             string            `json:"arch"`
		GeneratedAt      time.Time         `json:"generated_at"`
		Target           string            `json:"target"`
		ScanID           string            `json:"scan_id"`
		Options          map[string]string `json:"options"`
		EnabledProviders []string          `json:"enabled_providers"`
		CollectionStart  time.Time         `json:"collection_start"`
		CollectionEnd    time.Time         `json:"collection_end"`
		SourceStatus     []SourceState     `json:"source_status"`
		EvidenceRefs     []EvidenceRef     `json:"evidence_refs"`
		ConfigSnapshot   map[string]string `json:"config_snapshot"`
		AnalysisVersion  string            `json:"analysis_version"`
		ScoringVersion   string            `json:"scoring_version"`
		ReportVersion    string            `json:"report_version"`
	}{m.Version, m.Format, m.ToolVersion, m.GoVersion, m.OS, m.Arch, m.GeneratedAt,
		m.Target, m.ScanID, m.Options, m.EnabledProviders, m.CollectionStart, m.CollectionEnd,
		m.SourceStatus, m.EvidenceRefs, m.ConfigSnapshot,
		m.AnalysisVersion, m.ScoringVersion, m.ReportVersion}
}

func hashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ComputeHash hashes the manifest without its own hash field.
func (m Manifest) ComputeHash() string {
	b, err := json.Marshal(m.core())
	if err != nil {
		return hashBytes([]byte(err.Error()))
	}
	return hashBytes(b)
}

// WithHash returns a copy with a freshly computed integrity hash.
func (m Manifest) WithHash() Manifest { m.IntegrityHash = m.ComputeHash(); return m }

// VerifyIntegrity checks the manifest hash and schema version.
func (m Manifest) VerifyIntegrity() bool {
	return m.Version == ManifestVersion && m.Format == ManifestFormat &&
		m.IntegrityHash != "" && strings.EqualFold(m.IntegrityHash, m.ComputeHash())
}

// Redact converts configuration into a manifest-safe snapshot. API key values,
// tokens and passwords are never copied; only their presence is recorded.
func Redact(c config.Config) map[string]string {
	out := map[string]string{
		"data_dir": "<local-path>", "reports_dir": "<local-path>",
		"user_agent":  c.UserAgent,
		"timeout_sec": itoa(c.TimeoutSec), "workers": itoa(c.Workers),
		"rate_limit_ms": itoa(c.RateLimitMs), "cache_ttl_minutes": itoa(c.CacheTTLMin),
		"dns_server": c.DNSServer, "max_attachment_mb": itoa(c.MaxAttachmentMB),
		"ui_port": itoa(c.UIPort),
	}
	out["sources"] = strings.Join(c.Sources, ",")
	out["leak_providers"] = strings.Join(c.LeakProviders, ",")
	if c.LeaksFile != "" {
		out["leaks_file"] = "<local-path>"
	}
	for _, p := range c.ProtectedDomains {
		_ = p
	}
	out["protected_domains_count"] = itoa(len(c.ProtectedDomains))
	out["protected_brands_count"] = itoa(len(c.ProtectedBrands))
	out["brand_profiles_count"] = itoa(len(c.BrandProfiles))
	keys := make([]string, 0, len(c.APIKeys))
	for k := range c.APIKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out["api_keys_present"] = strings.Join(keys, ",")
	return out
}

// BuildOptions supplies analysis provenance that is not in the snapshot.
type BuildOptions struct {
	ScanID          string
	Config          config.Config
	ToolVersion     string // caller supplies this to avoid a package cycle
	GoVersion       string
	OS, Arch        string
	AnalysisVersion string
	ScoringVersion  string
	ReportVersion   string
	Now             func() time.Time
}

// Build creates a manifest from a stored snapshot. Only data present in the
// snapshot is referenced; no timestamp or source result is invented.
func Build(snap *model.Snapshot, o BuildOptions) (Manifest, error) {
	if snap == nil {
		return Manifest{}, fmt.Errorf("cannot build a manifest from a nil snapshot")
	}
	now := time.Now().UTC()
	if o.Now != nil {
		now = o.Now().UTC()
	}
	analysis, scoring, report := AnalysisVersion, ScoringVersion, ReportVersion
	if o.AnalysisVersion != "" {
		analysis = o.AnalysisVersion
	}
	if o.ScoringVersion != "" {
		scoring = o.ScoringVersion
	}
	if o.ReportVersion != "" {
		report = o.ReportVersion
	}
	tool := o.ToolVersion
	if tool == "" {
		tool = snap.Tool
	}
	if tool == "" {
		tool = "osintmap"
	}
	m := Manifest{Version: ManifestVersion, Format: ManifestFormat,
		ToolVersion: tool, GoVersion: o.GoVersion, OS: o.OS, Arch: o.Arch,
		GeneratedAt: now, Target: snap.Domain, ScanID: o.ScanID,
		Options: copyMap(snap.Options), EnabledProviders: enabledProviders(snap),
		CollectionStart: snap.StartedAt, CollectionEnd: snap.FinishedAt,
		AnalysisVersion: analysis, ScoringVersion: scoring, ReportVersion: report,
		ConfigSnapshot: Redact(o.Config)}
	for _, s := range snap.Sources {
		status := "ok"
		switch {
		case s.Error != "":
			status = "failed"
		case s.Partial:
			status = "partial"
		}
		m.SourceStatus = append(m.SourceStatus, SourceState{Name: s.Name, Status: status, Error: s.Error})
	}
	for _, e := range snap.Evidence {
		m.EvidenceRefs = append(m.EvidenceRefs, EvidenceRef{ID: e.ID, Hash: e.SHA256, ContentHash: e.SHA256})
	}
	sort.Slice(m.EvidenceRefs, func(i, j int) bool { return m.EvidenceRefs[i].ID < m.EvidenceRefs[j].ID })
	sort.Slice(m.SourceStatus, func(i, j int) bool { return m.SourceStatus[i].Name < m.SourceStatus[j].Name })
	return m.WithHash(), nil
}

func copyMap(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

func enabledProviders(snap *model.Snapshot) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range snap.Sources {
		if !seen[s.Name] {
			seen[s.Name] = true
			out = append(out, s.Name)
		}
	}
	sort.Strings(out)
	return out
}

// Write persists a manifest next to a report folder's other artefacts.
func Write(dir string, m Manifest) error {
	if err := os.MkdirAll(dir, fsutil.DirMode); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), append(b, '\n'), fsutil.FileMode)
}

// Load reads and structurally validates a manifest file.
func Load(path string) (Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("corrupt manifest: %w", err)
	}
	return m, nil
}

// Mode distinguishes what can actually be reproduced.
type Mode string

const (
	ModeReplay  Mode = "historical-replay"
	ModeOffline Mode = "offline-analysis"
	ModeLive    Mode = "new-live-collection"
)

// ModeDescription explains the boundary of a reproducibility mode honestly.
type ModeDescription struct {
	Mode            Mode   `json:"mode"`
	Reproducible    string `json:"reproducible"`
	NotReproducible string `json:"not_reproducible"`
	Explanation     string `json:"explanation"`
}

// DescribeMode returns an explicit account of what a mode can and cannot do.
func DescribeMode(mode Mode) ModeDescription {
	switch mode {
	case ModeReplay:
		return ModeDescription{Mode: mode,
			Reproducible:    "analysis of the stored evidence, scoring, relationships and report rendering",
			NotReproducible: "any new provider response; no network requests are made",
			Explanation:     "Historical replay re-runs deterministic analysis over the exact stored observations."}
	case ModeOffline:
		return ModeDescription{Mode: mode,
			Reproducible:    "analysis of previously collected data and comparison of stored snapshots",
			NotReproducible: "data that was never collected; results may differ if analysis/scoring versions changed",
			Explanation:     "Offline analysis can use a different analysis version and is not necessarily byte-identical to the original."}
	case ModeLive:
		return ModeDescription{Mode: mode,
			Reproducible:    "the collection configuration and the analysis applied to the new data",
			NotReproducible: "the original provider responses; external providers change over time",
			Explanation:     "A new live collection is a comparison run, NOT an exact replay of the original investigation."}
	default:
		return ModeDescription{Mode: mode, Reproducible: "unknown",
			NotReproducible: "unknown", Explanation: "Unsupported reproducibility mode."}
	}
}

// Check is one verification result.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Verification is the result of verifying a manifest against evidence and config.
type Verification struct {
	OK       bool     `json:"ok"`
	Checks   []Check  `json:"checks"`
	Problems []string `json:"problems,omitempty"`
}

// Verify checks manifest integrity, evidence presence/hashes, version support
// and configuration differences. Missing evidence is never treated as a hash
// match; an unavailable provider is reported as a status, not as a data change.
func Verify(m Manifest, actual []EvidenceRef, cfg config.Config) Verification {
	v := Verification{}
	add := func(name string, ok bool, detail string) {
		v.Checks = append(v.Checks, Check{Name: name, OK: ok, Detail: detail})
		if !ok {
			v.Problems = append(v.Problems, name+": "+detail)
		}
	}
	add("manifest integrity", m.VerifyIntegrity(), "hash and schema version")
	add("analysis version supported", m.AnalysisVersion == AnalysisVersion || m.AnalysisVersion == "",
		"manifest analysis version "+m.AnalysisVersion)

	byID := map[string]EvidenceRef{}
	var duplicates []string
	for _, e := range actual {
		if _, ok := byID[e.ID]; ok {
			duplicates = append(duplicates, e.ID)
		}
		byID[e.ID] = e
	}
	add("no duplicate evidence", len(duplicates) == 0, strings.Join(duplicates, ","))

	missing, modified := 0, 0
	for _, ref := range m.EvidenceRefs {
		got, ok := byID[ref.ID]
		if !ok {
			missing++
			continue
		}
		if ref.Hash != "" && !strings.EqualFold(ref.Hash, got.Hash) {
			modified++
		}
	}
	add("evidence present", missing == 0, fmt.Sprintf("%d missing evidence record(s)", missing))
	add("evidence hashes match", modified == 0, fmt.Sprintf("%d modified evidence record(s)", modified))

	current := Redact(cfg)
	diffs := 0
	for _, k := range []string{"sources", "leak_providers", "timeout_sec", "workers", "dns_server"} {
		if m.ConfigSnapshot[k] != current[k] {
			diffs++
		}
	}
	add("configuration comparable", diffs == 0, fmt.Sprintf("%d collection-relevant config field(s) differ", diffs))
	v.OK = len(v.Problems) == 0
	return v
}

// Difference is one field-level change between two investigations.
type Difference struct {
	Kind        string `json:"kind"`
	Field       string `json:"field"`
	Old         string `json:"old,omitempty"`
	New         string `json:"new,omitempty"`
	Explanation string `json:"explanation"`
}

// Comparison is a deterministic comparison of two investigation manifests.
type Comparison struct {
	Reproducible  bool         `json:"reproducible"`
	Differences   []Difference `json:"differences"`
	Notes         []string     `json:"notes,omitempty"`
	AvailableOnly bool         `json:"availability_only"`
}

// Compare two investigations. Source availability differences are reported as
// availability notes, never as false data changes.
func Compare(a, b Manifest, aFindings, bFindings []model.Finding) Comparison {
	c := Comparison{Reproducible: a.AnalysisVersion == b.AnalysisVersion &&
		a.ScoringVersion == b.ScoringVersion && a.Target == b.Target}
	if a.AnalysisVersion != b.AnalysisVersion {
		c.Differences = append(c.Differences, Difference{Kind: "analysis", Field: "analysis_version",
			Old: a.AnalysisVersion, New: b.AnalysisVersion,
			Explanation: "analysis logic changed; output differences are expected"})
	}
	if a.ScoringVersion != b.ScoringVersion {
		c.Differences = append(c.Differences, Difference{Kind: "scoring", Field: "scoring_version",
			Old: a.ScoringVersion, New: b.ScoringVersion, Explanation: "priority scoring logic changed"})
	}
	if a.Target != b.Target {
		c.Differences = append(c.Differences, Difference{Kind: "target", Field: "target",
			Old: a.Target, New: b.Target, Explanation: "different investigation targets"})
	}
	ak, bk := map[string]string{}, map[string]string{}
	for _, k := range []string{"sources", "leak_providers", "timeout_sec", "workers", "dns_server"} {
		ak[k], bk[k] = a.ConfigSnapshot[k], b.ConfigSnapshot[k]
		if ak[k] != bk[k] {
			c.Differences = append(c.Differences, Difference{Kind: "configuration", Field: k,
				Old: ak[k], New: bk[k], Explanation: "collection configuration changed"})
		}
	}
	aEv := map[string]string{}
	for _, e := range a.EvidenceRefs {
		aEv[e.ID] = e.Hash
	}
	evDiff := 0
	for _, e := range b.EvidenceRefs {
		old, ok := aEv[e.ID]
		if !ok {
			evDiff++
			continue
		}
		if !strings.EqualFold(old, e.Hash) {
			evDiff++
		}
		delete(aEv, e.ID)
	}
	evDiff += len(aEv)
	if evDiff > 0 {
		c.Differences = append(c.Differences, Difference{Kind: "evidence", Field: "evidence_refs",
			Old: itoa(len(a.EvidenceRefs)), New: itoa(len(b.EvidenceRefs)),
			Explanation: fmt.Sprintf("%d evidence reference/hash difference(s); inspect hashes before calling these data changes", evDiff)})
	}
	aStatus := map[string]string{}
	for _, s := range a.SourceStatus {
		aStatus[s.Name] = s.Status
	}
	for _, s := range b.SourceStatus {
		old := aStatus[s.Name]
		if old != s.Status && (s.Status == "failed" || s.Status == "unavailable" || old == "failed" || old == "unavailable") {
			c.Notes = append(c.Notes, fmt.Sprintf("source %s availability changed from %s to %s; this is a collection-status difference, not proof of a data change", s.Name, old, s.Status))
			c.AvailableOnly = true
		}
	}
	aF, bF := map[string]bool{}, map[string]bool{}
	for _, f := range aFindings {
		aF[f.Key()] = true
	}
	for _, f := range bFindings {
		bF[f.Key()] = true
	}
	added, removed := 0, 0
	for k := range bF {
		if !aF[k] {
			added++
		}
	}
	for k := range aF {
		if !bF[k] {
			removed++
		}
	}
	if added > 0 || removed > 0 {
		c.Differences = append(c.Differences, Difference{Kind: "findings", Field: "finding_keys",
			Old: itoa(len(aFindings)), New: itoa(len(bFindings)),
			Explanation: fmt.Sprintf("%d added, %d removed finding(s) by stable key", added, removed)})
	}
	sort.Slice(c.Differences, func(i, j int) bool {
		if c.Differences[i].Kind != c.Differences[j].Kind {
			return c.Differences[i].Kind < c.Differences[j].Kind
		}
		return c.Differences[i].Field < c.Differences[j].Field
	})
	sort.Strings(c.Notes)
	return c
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
