package audit

import (
	"encoding/json"
	"fmt"
	"os"
)

// Report describes the result of verifying an audit log's hash chain.
type Report struct {
	Entries  int    `json:"entries"`
	Legacy   int    `json:"legacy"`
	Valid    bool   `json:"valid"`
	BrokenAt int    `json:"broken_at,omitempty"`
	Reason   string `json:"reason,omitempty"`
	LastHash string `json:"last_hash"`
}

// Validate recomputes every chained entry, checks sequence continuity and
// verifies each link. Entries written by older builds (no hash field) are
// counted as legacy and skipped; they form the unchained baseline.
func Validate(path string) (Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return Report{Valid: false, Reason: "audit log unavailable"}, err
	}
	defer f.Close()
	out := Report{Valid: true}
	var prevSeq uint64
	var prevHash string
	lineNo := 0
	err = scanLines(f, func(line []byte) error {
		lineNo++
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			out.Valid = false
			out.BrokenAt = lineNo
			out.Reason = "malformed entry"
			return fmt.Errorf("audit line %d: %w", lineNo, err)
		}
		out.Entries++
		if e.Hash == "" {
			out.Legacy++
			return nil
		}
		if e.Seq != prevSeq+1 {
			out.Valid = false
			out.BrokenAt = lineNo
			out.Reason = "sequence gap"
			return fmt.Errorf("audit line %d: expected seq %d, got %d", lineNo, prevSeq+1, e.Seq)
		}
		if e.PrevHash != prevHash {
			out.Valid = false
			out.BrokenAt = lineNo
			out.Reason = "chain link mismatch"
			return fmt.Errorf("audit line %d: prev_hash mismatch", lineNo)
		}
		want := ComputeHash(e)
		if want != e.Hash {
			out.Valid = false
			out.BrokenAt = lineNo
			out.Reason = "entry hash mismatch"
			return fmt.Errorf("audit line %d: hash mismatch", lineNo)
		}
		prevSeq = e.Seq
		prevHash = e.Hash
		out.LastHash = e.Hash
		return nil
	})
	if err != nil {
		return out, nil // out carries the precise reason; do not leak the raw error
	}
	return out, nil
}
