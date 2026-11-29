// Package caseflow adds investigation workflow, assignment and evidence
// attach helpers on top of the existing cases.Store. It never changes the
// legacy case schema: workflow metadata is stored in a sidecar file.
package caseflow

// State is a workflow state. The subset open/closed/archived maps directly to
// the legacy cases.Case.Status values; the remaining states are additive.
type State string

const (
	New           State = "new"
	Open          State = "open"
	Assigned      State = "assigned"
	Investigating State = "investigating"
	Escalated     State = "escalated"
	Resolved      State = "resolved"
	Closed        State = "closed"
	Archived      State = "archived"
)

func States() []State {
	return []State{New, Open, Assigned, Investigating, Escalated, Resolved, Closed, Archived}
}

// transitions is the complete, conservative state machine. Backward edges are
// permitted only for explicit, auditable reasons (reopen/escalate).
var transitions = map[State][]State{
	New:           {Open, Assigned, Closed, Archived},
	Open:          {Assigned, Investigating, Escalated, Resolved, Closed, Archived},
	Assigned:      {Investigating, Escalated, Resolved, Closed, Archived},
	Investigating: {Escalated, Resolved, Closed, Archived},
	Escalated:     {Investigating, Resolved, Closed, Archived},
	Resolved:      {Closed, Escalated, Archived},
	Closed:        {Archived, Open},
	Archived:      {Open},
}

// Can reports whether a transition is permitted.
func Can(from, to State) bool {
	for _, s := range transitions[from] {
		if s == to {
			return true
		}
	}
	return from == to
}

// Next returns the permitted target states in stable order.
func Next(from State) []State { return append([]State(nil), transitions[from]...) }

// Valid reports whether a string names a known state.
func Valid(s string) bool {
	for _, st := range States() {
		if string(st) == s {
			return true
		}
	}
	return false
}
