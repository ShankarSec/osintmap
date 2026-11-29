package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// IntegrityReport is the `osintmap verify` result for an evidence bundle.
type IntegrityReport struct {
	Directory   string      `json:"directory"`
	Files       *Result     `json:"files"`
	Chain       ChainResult `json:"chain"`
	Missing     []string    `json:"missing,omitempty"`
	Modified    []string    `json:"modified,omitempty"`
	Extra       []string    `json:"extra,omitempty"`
	Corrupted   []string    `json:"corrupted,omitempty"`
	ChainIssues []string    `json:"chain_issues,omitempty"`
	Checks      []string    `json:"checks"`
	Health      string      `json:"health"`
	TrustScore  int         `json:"trust_score"`
	GeneratedAt time.Time   `json:"generated_at"`
}

// VerifyCase checks file hashes, the custody chain, expected case files and
// recorded artifact hashes. It never mutates the directory it inspects.
func VerifyCase(dir string) (*IntegrityReport, error) {
	r := &IntegrityReport{
		Directory: dir, Health: "healthy", TrustScore: 100,
		Chain: ChainResult{Valid: true}, GeneratedAt: time.Now().UTC(),
	}
	files, err := Verify(dir)
	if err != nil {
		r.Corrupted = append(r.Corrupted, err.Error())
		r.Health, r.TrustScore = "compromised", 0
		return r, nil
	}
	r.Files = files
	r.Missing, r.Modified, r.Extra = files.Missing, files.Modified, files.Extra
	r.Checks = append(r.Checks, "SHA256SUMS.txt: "+formatInt(len(files.OK))+" matching file(s)")

	isCase := fileExists(filepath.Join(dir, "email.eml")) || fileExists(filepath.Join(dir, "iocs.json"))
	custodyPath := filepath.Join(dir, "custody.json")
	artifactsPath := filepath.Join(dir, "artifacts.json")
	switch {
	case !fileExists(custodyPath):
		if isCase {
			r.Checks = append(r.Checks, "custody chain: absent (legacy case bundle)")
		} else {
			r.Checks = append(r.Checks, "custody chain: not applicable")
		}
	default:
		events, err := ReadCustody(dir)
		if err != nil {
			r.Corrupted = append(r.Corrupted, "custody.json: "+err.Error())
			r.Chain = ChainResult{Valid: false}
		} else {
			r.Chain = verifyEvents(events)
			r.ChainIssues = r.Chain.Issues
			r.Checks = append(r.Checks, "custody chain: "+formatInt(r.Chain.Count)+" event(s)")
		}
	}
	if isCase {
		for rel := range CaseFiles {
			if fileExists(filepath.Join(dir, filepath.FromSlash(string(rel)))) {
				continue
			}
			// A case bundle may legitimately omit campaign or relationship
			// files when no such finding existed; email and headers are not.
			if rel == "email.eml" || rel == "headers.txt" {
				addMissing(r, string(rel))
			}
		}
	}
	if fileExists(artifactsPath) {
		artifacts, err := ReadArtifacts(dir)
		if err != nil {
			r.Corrupted = append(r.Corrupted, "artifacts.json: "+err.Error())
		} else {
			r.Checks = append(r.Checks, "artifact registry: "+formatInt(len(artifacts))+" artifact(s)")
			for _, a := range artifacts {
				if !safeRel(a.Path) {
					r.Corrupted = append(r.Corrupted, "unsafe artifact path: "+a.Path)
					continue
				}
				h, err := FileHash(filepath.Join(dir, filepath.FromSlash(a.Path)))
				if err != nil {
					addMissing(r, a.Path)
					continue
				}
				if !strings.EqualFold(h, a.SHA256) {
					addModified(r, a.Path)
				}
			}
		}
	}

	r.TrustScore = trustScore(r)
	switch {
	case r.TrustScore >= 90 && len(r.Corrupted) == 0:
		r.Health = "healthy"
	case r.TrustScore >= 60:
		r.Health = "degraded"
	default:
		r.Health = "compromised"
	}
	return r, nil
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func addMissing(r *IntegrityReport, name string) {
	for _, v := range r.Missing {
		if v == name {
			return
		}
	}
	r.Missing = append(r.Missing, name)
}

func addModified(r *IntegrityReport, name string) {
	for _, v := range r.Modified {
		if v == name {
			return
		}
	}
	r.Modified = append(r.Modified, name)
}

func trustScore(r *IntegrityReport) int {
	score := 100
	score -= min(len(r.Modified)*25, 50)
	score -= min(len(r.Missing)*20, 40)
	score -= min(len(r.Extra)*5, 15)
	score -= min(len(r.ChainIssues)*15, 30)
	score -= min(len(r.Corrupted)*20, 40)
	if score < 0 {
		return 0
	}
	return score
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func formatInt(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	buf := [20]byte{}
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// Clean reports whether the bundle passed every check.
func (r *IntegrityReport) Clean() bool {
	return r != nil && r.Health == "healthy" && len(r.Modified) == 0 && len(r.Missing) == 0 && len(r.Corrupted) == 0 && r.Chain.Valid
}
