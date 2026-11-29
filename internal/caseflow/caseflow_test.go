package caseflow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	cases "osintmap/internal/cases"
	"osintmap/internal/evidence"
)

func newManager(t *testing.T) *Manager {
	t.Helper()
	return NewManager(cases.Store{Dir: filepath.Join(t.TempDir(), "cases")})
}

func TestWorkflowLifecycle(t *testing.T) {
	m := newManager(t)
	c, err := m.Create("Phish wave", "Suspected credential phishing", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := m.State(c.ID); st != New {
		t.Fatalf("initial state %s", st)
	}
	for _, to := range []State{Open, Assigned, Investigating, Escalated, Resolved, Closed, Archived} {
		if err := m.Transition(c.ID, to, "analyst", "test transition"); err != nil {
			t.Fatalf("transition to %s: %v", to, err)
		}
		if st, _ := m.State(c.ID); st != to {
			t.Fatalf("state = %s, want %s", st, to)
		}
	}
	stored, err := m.Store.Open(c.ID)
	if err != nil || stored.Status != string(Archived) {
		t.Fatalf("legacy status not updated: %+v %v", stored, err)
	}
	res, err := m.VerifyHistory(c.ID)
	if err != nil || !res.Valid || res.Count < 8 {
		t.Fatalf("bad history: %+v %v", res, err)
	}
}

func TestIllegalTransition(t *testing.T) {
	m := newManager(t)
	c, err := m.Create("case", "desc", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Transition(c.ID, Investigating, "analyst", "jump"); err == nil {
		t.Fatal("illegal transition accepted")
	}
	if err := m.Transition(c.ID, "bogus", "analyst", "bad"); err == nil {
		t.Fatal("unknown state accepted")
	}
}

func TestAssignmentAndValidation(t *testing.T) {
	m := newManager(t)
	c, _ := m.Create("case", "desc", "analyst")
	if err := m.Assign(c.ID, "alice", "Analyst", "triage"); err != nil {
		t.Fatal(err)
	}
	if st, _ := m.State(c.ID); st != Assigned {
		t.Fatal("assignment did not move case to Assigned")
	}
	if err := m.Assign(c.ID, "bob", "Wizard", "bad role"); err == nil {
		t.Fatal("unknown role accepted")
	}
	if err := m.Assign(c.ID, "", "", "unassign"); err != nil {
		t.Fatal(err)
	}
}

func TestCommentsAndEvidence(t *testing.T) {
	m := newManager(t)
	c, _ := m.Create("case", "desc", "analyst")
	n, err := m.Comment(c.ID, "alice", "check the sender domain", cases.NoteObservation)
	if err != nil || n.ID == "" {
		t.Fatalf("comment failed: %+v %v", n, err)
	}
	if err := m.AttachEvidence(c.ID, "alice", "E0001", "E0002"); err != nil {
		t.Fatal(err)
	}
	if err := m.AttachEvidence(c.ID, "alice", "E0001"); err == nil {
		t.Fatal("duplicate evidence accepted")
	}
	if err := m.AttachEvidence(c.ID, "alice", "../escape"); err == nil {
		t.Fatal("path traversal accepted")
	}
	stored, _ := m.Store.Open(c.ID)
	if len(stored.EvidenceRefs) != 2 {
		t.Fatalf("evidence refs = %v", stored.EvidenceRefs)
	}
}

func TestCloseArchiveHelpers(t *testing.T) {
	m := newManager(t)
	c, _ := m.Create("case", "desc", "analyst")
	if err := m.Transition(c.ID, Open, "analyst", "begin"); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(c.ID, "analyst", "done"); err != nil {
		t.Fatal(err)
	}
	if err := m.Archive(c.ID, "analyst", "retention"); err != nil {
		t.Fatal(err)
	}
	if st, _ := m.State(c.ID); st != Archived {
		t.Fatalf("state %s", st)
	}
}

func TestTamperedHistoryDetected(t *testing.T) {
	m := newManager(t)
	c, _ := m.Create("case", "desc", "analyst")
	path, err := m.workflowPath(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var w workflowFile
	if err := json.Unmarshal(b, &w); err != nil || len(w.Events) == 0 {
		t.Fatalf("bad sidecar: %v", err)
	}
	// Change a stored event without recomputing the chain hash.
	w.Events[0].Action = "tampered"
	b, err = json.MarshalIndent(w, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := m.VerifyHistory(c.ID)
	if err != nil || res.Valid {
		t.Fatalf("tampered history accepted: %+v %v", res, err)
	}
}

func TestConcurrentComments(t *testing.T) {
	m := newManager(t)
	c, _ := m.Create("case", "desc", "analyst")
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Comment(c.ID, "analyst", "concurrent note", cases.NoteGeneral); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	h, err := m.History(c.ID)
	if err != nil || len(h) != 25 {
		t.Fatalf("history length %d, err %v", len(h), err)
	}
	if res := evidence.VerifyChainEvents(h); !res.Valid {
		t.Fatalf("chain invalid: %+v", res)
	}
}

func BenchmarkCreateAndTransition(b *testing.B) {
	dir := filepath.Join(b.TempDir(), "cases")
	m := NewManager(cases.Store{Dir: dir})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := m.Create("case", "desc", "analyst")
		if err != nil {
			b.Fatal(err)
		}
		_ = m.Transition(c.ID, Open, "analyst", "bench")
	}
	_ = time.Now
}
