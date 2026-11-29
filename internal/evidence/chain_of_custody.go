package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CustodyEvent is one immutable chain-of-custody record. ArtifactHash is the
// SHA-256 of the artifact at the time of the action; ChainHash binds the event
// to its predecessor.
type CustodyEvent struct {
	Seq          int       `json:"seq"`
	Timestamp    time.Time `json:"timestamp"`
	User         string    `json:"user"`
	Action       string    `json:"action"`
	ArtifactID   string    `json:"artifact_id"`
	ArtifactHash string    `json:"artifact_hash"`
	CaseID       string    `json:"case_id"`
	Reason       string    `json:"reason"`
	Operation    string    `json:"operation"`
	PreviousHash string    `json:"previous_hash"`
	ChainHash    string    `json:"chain_hash"`
}

// CustodyChain is append-only: there is no remove or update operation, and
// Events returns copies. A local chain records who did what; it is not a
// trusted timestamp or proof of non-repudiation.
type CustodyChain struct {
	mu     sync.Mutex
	events []CustodyEvent
}

func NewCustodyChain() *CustodyChain { return &CustodyChain{} }

// Append adds one event and returns the stored copy with its chain hash.
func (c *CustodyChain) Append(e CustodyEvent) CustodyEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	e.Seq = len(c.events) + 1
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	} else {
		e.Timestamp = e.Timestamp.UTC()
	}
	if len(c.events) > 0 {
		e.PreviousHash = c.events[len(c.events)-1].ChainHash
	}
	e.ChainHash = custodyHash(e)
	c.events = append(c.events, e)
	return e
}

// Events returns a defensive copy of the chain.
func (c *CustodyChain) Events() []CustodyEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]CustodyEvent(nil), c.events...)
}

// ChainResult is the outcome of validating a custody chain.
type ChainResult struct {
	Valid  bool     `json:"valid"`
	Count  int      `json:"count"`
	Issues []string `json:"issues,omitempty"`
}

// Verify checks sequence continuity, previous-hash links and each event hash.
func (c *CustodyChain) Verify() ChainResult {
	return verifyEvents(c.Events())
}

// VerifyChainEvents validates a set of stored events without rebuilding them,
// so tampered sequence numbers or hashes cannot be silently repaired.
func VerifyChainEvents(events []CustodyEvent) ChainResult { return verifyEvents(events) }

func verifyEvents(events []CustodyEvent) ChainResult {
	res := ChainResult{Valid: true, Count: len(events)}
	prev := ""
	for i, e := range events {
		if e.Seq != i+1 {
			res.Valid = false
			res.Issues = append(res.Issues, fmt.Sprintf("event %d has sequence %d", i+1, e.Seq))
		}
		if e.PreviousHash != prev {
			res.Valid = false
			res.Issues = append(res.Issues, fmt.Sprintf("event %d breaks the previous-hash link", i+1))
		}
		if want := custodyHash(e); !strings.EqualFold(want, e.ChainHash) {
			res.Valid = false
			res.Issues = append(res.Issues, fmt.Sprintf("event %d hash mismatch", i+1))
		}
		prev = e.ChainHash
	}
	return res
}

func esc(s string) string {
	s = strings.ReplaceAll(s, "|", "%7C")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

func custodyHash(e CustodyEvent) string {
	payload := strings.Join([]string{
		fmt.Sprint(e.Seq), e.Timestamp.UTC().Format(time.RFC3339Nano),
		esc(e.User), esc(e.Action), esc(e.ArtifactID), esc(e.ArtifactHash),
		esc(e.CaseID), esc(e.Reason), esc(e.Operation), esc(e.PreviousHash),
	}, "|")
	h := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(h[:])
}
