package audit

import (
	"context"
	"fmt"
	"time"
)

// Engine builds and records audit entries. Callers must treat a non-nil error
// as fatal for the mutation they are performing.
type Engine struct {
	Writer *Writer
	Now    func() time.Time
	Actor  string
	Role   string
}

// New returns an engine writing to path with sensible local defaults.
func New(path string) *Engine {
	return &Engine{
		Writer: NewWriter(path),
		Now:    func() time.Time { return time.Now().UTC() },
		Actor:  "local-operator",
		Role:   "Admin",
	}
}

// SetIdentity records who performed the operation. The role is supplied by
// the server, never by the request.
func (e *Engine) SetIdentity(actor, role string) {
	if actor != "" {
		e.Actor = actor
	}
	if role != "" {
		e.Role = role
	}
}

// Record appends one durable event. action is dot-namespaced (e.g.
// "note.create"), result is one of attempt|success|failed|denied.
func (e *Engine) Record(_ context.Context, action, target, result, detail string) error {
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	entry := &Entry{
		ID:        fmt.Sprintf("AUD-%d", now.UnixNano()),
		Timestamp: now.Format(time.RFC3339),
		Actor:     e.Actor,
		Role:      e.Role,
		Action:    action,
		Target:    target,
		Result:    result,
		Detail:    detail,
	}
	return e.Writer.Append(entry)
}

// Probe verifies that the audit destination is writable before a mutation
// starts. It writes a real "audit.probe" entry, so a later failure cannot be
// caused by a destination that was unwritable all along.
func (e *Engine) Probe(ctx context.Context) error {
	return e.Record(ctx, "audit.probe", "audit-log", "success", "preflight")
}
