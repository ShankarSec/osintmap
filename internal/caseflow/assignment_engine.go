package caseflow

import (
	"strings"
	"time"

	"osintmap/internal/rbac"
)

// Assignment records who is responsible for a case and why.
type Assignment struct {
	Assignee   string    `json:"assignee"`
	Role       string    `json:"role"`
	Reason     string    `json:"reason,omitempty"`
	AssignedAt time.Time `json:"assigned_at"`
}

// AssignmentEngine validates and records assignments. It uses the existing
// RBAC role vocabulary rather than inventing a parallel one.
type AssignmentEngine struct{}

// Validate checks an assignee/role pair. Empty assignee means unassign.
func (AssignmentEngine) Validate(assignee, role string) error {
	if strings.TrimSpace(assignee) == "" {
		return nil
	}
	if role == "" {
		return &AssignmentError{"a role is required when assigning a case"}
	}
	known := false
	for _, candidate := range []string{"admin", "analyst", "investigator", "viewer"} {
		if strings.EqualFold(candidate, role) {
			known = true
		}
	}
	if !known {
		return &AssignmentError{"unknown role: " + role}
	}
	return nil
}

// NewAssignment builds a timestamped assignment.
func (AssignmentEngine) NewAssignment(assignee, role, reason string, now time.Time) Assignment {
	return Assignment{
		Assignee: strings.TrimSpace(assignee), Role: string(rbac.NormalizeRole(role)),
		Reason: strings.TrimSpace(reason), AssignedAt: now.UTC(),
	}
}

// AssignmentError is a typed validation error.
type AssignmentError struct{ Msg string }

func (e *AssignmentError) Error() string { return e.Msg }
