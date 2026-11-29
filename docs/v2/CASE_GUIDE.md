# OSINTMAP Case Guide

## States

`new → open → assigned → investigating → escalated → resolved → closed → archived`, with explicit reopen/escalate edges (`closed → open`, `archived → open`, `resolved → escalated`).

## Workflow API (`internal/cases`, package `caseflow`)

| Function | Purpose |
|---|---|
| `Manager.Create(name, description, owner)` | Create a case in `new` |
| `Manager.Transition(id, state, user, reason)` | Validate and apply a state change |
| `Manager.Assign(id, assignee, role, reason)` | Assign using existing RBAC roles |
| `Manager.Comment(id, author, text, type)` | Add an analyst note (never evidence) |
| `Manager.AttachEvidence(id, user, refs...)` | Attach evidence references by ID |
| `Manager.Close/Archive(id, user, reason)` | Legacy-compatible close/archive |
| `Manager.History/VerifyHistory(id)` | Read and verify the custody chain |

## Compatibility

The legacy `internal/case` schema (`case.json`, `manifest.json`) is unchanged. Workflow metadata lives in a sidecar `workflow.json`. Legacy `cases.Store` clients continue to see `open`/`closed`/`archived` strings; new states render as open in legacy reports.
