// Package api defines the stable HTTP response contract shared by every
// OSINTMAP endpoint. Error bodies are uniform so clients can handle failures
// without parsing human-readable prose; success payloads keep their existing
// shape for backwards compatibility with the embedded UI and stored reports.
package api

import (
	"encoding/json"
	"net/http"
)

// Stable machine-readable error codes.
const (
	CodeBadRequest       = "BAD_REQUEST"
	CodeUnauthenticated  = "UNAUTHENTICATED"
	CodeForbidden        = "FORBIDDEN"
	CodeCSRFFailed       = "CSRF_FAILED"
	CodeHostRejected     = "HOST_REJECTED"
	CodeNotFound         = "NOT_FOUND"
	CodeMethodNotAllowed = "METHOD_NOT_ALLOWED"
	CodeValidationFailed = "VALIDATION_FAILED"
	CodeConflict         = "CONFLICT"
	CodeRateLimited      = "RATE_LIMITED"
	CodeInternal         = "INTERNAL_ERROR"
	CodeAuditFailed      = "AUDIT_WRITE_FAILED"
	CodeCaseNotFound     = "CASE_NOT_FOUND"
)

// ErrorResponse is the canonical error envelope:
//
//	{"success":false,"error_code":"CASE_NOT_FOUND","message":"Case does not exist"}
type ErrorResponse struct {
	Success   bool   `json:"success"`
	ErrorCode string `json:"error_code"`
	Message   string `json:"message"`
}

// SuccessResponse is the envelope used by new (v2) endpoints. Legacy endpoints
// still return their original data directly; see package documentation.
type SuccessResponse struct {
	Success bool `json:"success"`
	Data    any  `json:"data"`
}

// WriteError writes a normalised error response. message must already be safe
// for display (no local paths, no internal error strings).
func WriteError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorResponse{Success: false, ErrorCode: code, Message: message})
}

// WriteSuccess writes the success envelope for new endpoints.
func WriteSuccess(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(SuccessResponse{Success: true, Data: data})
}
