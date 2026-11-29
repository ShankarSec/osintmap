package caseflow

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	cases "osintmap/internal/cases"
	"osintmap/internal/evidence"
	"osintmap/internal/fsutil"
)

var caseIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,95}$`)

// workflowFile is an additive sidecar. The legacy case.json/manifest.json
// schema is never modified, so old readers and hashes keep working.
type workflowFile struct {
	CaseID     string                  `json:"case_id"`
	State      State                   `json:"state"`
	Assignment *Assignment             `json:"assignment,omitempty"`
	Events     []evidence.CustodyEvent `json:"events"`
}

// Manager is the investigation workflow entry point. It is thread-safe and
// delegates persistence to the existing cases.Store.
type Manager struct {
	Store cases.Store
	Now   func() time.Time
	mu    sync.Mutex
}

func NewManager(store cases.Store) *Manager {
	return &Manager{Store: store, Now: time.Now}
}

func (m *Manager) now() time.Time {
	if m.Now == nil {
		return time.Now().UTC()
	}
	return m.Now().UTC()
}

func (m *Manager) workflowPath(id string) (string, error) {
	if !caseIDRe.MatchString(id) {
		return "", fmt.Errorf("unsafe case ID %q", id)
	}
	return filepath.Join(m.Store.Dir, id, "workflow.json"), nil
}

func (m *Manager) loadWorkflow(id string) (workflowFile, error) {
	path, err := m.workflowPath(id)
	if err != nil {
		return workflowFile{}, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			c, err := m.Store.Open(id)
			if err != nil {
				return workflowFile{}, err
			}
			return workflowFile{CaseID: id, State: State(c.Status)}, nil
		}
		return workflowFile{}, err
	}
	var w workflowFile
	if err := json.Unmarshal(b, &w); err != nil {
		return workflowFile{}, fmt.Errorf("corrupted workflow sidecar: %w", err)
	}
	return w, nil
}

func (m *Manager) saveWorkflow(w workflowFile) error {
	path, err := m.workflowPath(w.CaseID)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), fsutil.FileMode)
}

func (m *Manager) appendEvent(w *workflowFile, user, action, reason, operation, hash string) error {
	c := evidence.NewCustodyChain()
	for _, e := range w.Events {
		_ = c.Append(e) // rebuild chain; stored events are preserved verbatim
	}
	ev := c.Append(evidence.CustodyEvent{
		Timestamp: m.now(), User: user, Action: action,
		ArtifactID: w.CaseID, ArtifactHash: hash, CaseID: w.CaseID,
		Reason: reason, Operation: operation,
	})
	w.Events = c.Events()
	_ = ev
	return nil
}

// Create creates a case in the New state with an initial custody event.
func (m *Manager) Create(name, description, owner string) (cases.Case, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := cases.NewCase(name, description, m.now())
	if err != nil {
		return cases.Case{}, err
	}
	c.Status = string(New)
	stored, err := m.Store.Create(c)
	if err != nil {
		return cases.Case{}, err
	}
	w := workflowFile{CaseID: stored.ID, State: New}
	if err := m.appendEvent(&w, owner, "create", "case created", string(New), stored.Hash()); err != nil {
		return cases.Case{}, err
	}
	if err := m.saveWorkflow(w); err != nil {
		return cases.Case{}, err
	}
	return stored, nil
}

// Transition moves a case to a permitted state and records why.
func (m *Manager) Transition(id string, to State, user, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !Valid(string(to)) {
		return fmt.Errorf("unknown state %q", to)
	}
	c, err := m.Store.Open(id)
	if err != nil {
		return err
	}
	w, err := m.loadWorkflow(id)
	if err != nil {
		return err
	}
	if !Can(w.State, to) {
		return fmt.Errorf("illegal transition %s -> %s", w.State, to)
	}
	c.Status = string(to)
	if err := m.Store.Update(c); err != nil {
		return err
	}
	w.State = to
	if err := m.appendEvent(&w, user, "transition", reason, string(to), c.Hash()); err != nil {
		return err
	}
	return m.saveWorkflow(w)
}

// Assign records an assignment and moves a New/Open case to Assigned.
func (m *Manager) Assign(id, assignee, role, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := (AssignmentEngine{}).Validate(assignee, role); err != nil {
		return err
	}
	c, err := m.Store.Open(id)
	if err != nil {
		return err
	}
	w, err := m.loadWorkflow(id)
	if err != nil {
		return err
	}
	a := (AssignmentEngine{}).NewAssignment(assignee, role, reason, m.now())
	if strings.TrimSpace(a.Assignee) == "" {
		w.Assignment = nil
	} else {
		w.Assignment = &a
	}
	if Can(w.State, Assigned) && w.State != Assigned {
		c.Status = string(Assigned)
		w.State = Assigned
		if err := m.Store.Update(c); err != nil {
			return err
		}
	}
	if err := m.appendEvent(&w, assignee, "assign", reason, "assign", c.Hash()); err != nil {
		return err
	}
	return m.saveWorkflow(w)
}

// Comment appends an analyst note. Notes are never treated as evidence.
func (m *Manager) Comment(id, author, text string, typ cases.NoteType) (cases.Note, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, err := m.Store.AddNote(id, cases.Note{Type: typ, Author: author, Text: text, CreatedAt: m.now()})
	if err != nil {
		return cases.Note{}, err
	}
	w, err := m.loadWorkflow(id)
	if err != nil {
		return n, err
	}
	if err := m.appendEvent(&w, author, "comment", "analyst note "+n.ID, n.ID, n.ID); err != nil {
		return n, err
	}
	return n, m.saveWorkflow(w)
}

// AttachEvidence attaches evidence references by ID only; no bytes are copied.
func (m *Manager) AttachEvidence(id, user string, refs ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.Store.Open(id)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, r := range c.EvidenceRefs {
		seen[r] = true
	}
	for _, r := range refs {
		if strings.TrimSpace(r) == "" || strings.ContainsAny(r, "/\\\x00") {
			return fmt.Errorf("invalid evidence reference %q", r)
		}
		if seen[r] {
			return fmt.Errorf("duplicate evidence reference %q", r)
		}
		seen[r] = true
		c.EvidenceRefs = append(c.EvidenceRefs, r)
	}
	if err := m.Store.Update(c); err != nil {
		return err
	}
	w, err := m.loadWorkflow(id)
	if err != nil {
		return err
	}
	if err := m.appendEvent(&w, user, "attach_evidence", strings.Join(refs, ","), "attach", c.Hash()); err != nil {
		return err
	}
	return m.saveWorkflow(w)
}

// Close closes a case using the legacy store semantics plus a workflow event.
func (m *Manager) Close(id, user, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Store.Close(id); err != nil {
		return err
	}
	c, err := m.Store.Open(id)
	if err != nil {
		return err
	}
	w, err := m.loadWorkflow(id)
	if err != nil {
		return err
	}
	w.State = Closed
	if err := m.appendEvent(&w, user, "close", reason, string(Closed), c.Hash()); err != nil {
		return err
	}
	return m.saveWorkflow(w)
}

// Archive archives a case using the legacy store semantics plus an event.
func (m *Manager) Archive(id, user, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Store.Archive(id); err != nil {
		return err
	}
	c, err := m.Store.Open(id)
	if err != nil {
		return err
	}
	w, err := m.loadWorkflow(id)
	if err != nil {
		return err
	}
	w.State = Archived
	if err := m.appendEvent(&w, user, "archive", reason, string(Archived), c.Hash()); err != nil {
		return err
	}
	return m.saveWorkflow(w)
}

// State returns the current workflow state.
func (m *Manager) State(id string) (State, error) {
	w, err := m.loadWorkflow(id)
	return w.State, err
}

// History returns the chained custody history of a case.
func (m *Manager) History(id string) ([]evidence.CustodyEvent, error) {
	w, err := m.loadWorkflow(id)
	if err != nil {
		return nil, err
	}
	return w.Events, nil
}

// VerifyHistory validates the workflow custody chain.
func (m *Manager) VerifyHistory(id string) (evidence.ChainResult, error) {
	h, err := m.History(id)
	if err != nil {
		return evidence.ChainResult{}, err
	}
	return evidence.VerifyChainEvents(h), nil
}
