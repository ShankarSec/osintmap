// Package apiv2 implements the read-only, versioned /api/v2 surface. It is an
// additive projection over existing OSINTMAP data: no legacy route changes and
// no new mutating endpoint is introduced.
package apiv2

import (
	"net/http"

	"osintmap/internal/api"
)

const (
	APIVersion    = "2.0.0"
	VersionHeader = "X-OSINTMAP-API-Version"
	SchemaVersion = "2.0.0"
)

// Endpoints is the stable v2 endpoint catalogue.
var Endpoints = []string{
	"cases", "ips", "emails", "authentication", "iocs", "correlation",
	"campaigns", "evidence", "story", "reports", "mitre", "health",
}

// Meta carries versioning and pagination information in every response.
type Meta struct {
	Version  string `json:"version"`
	Page     int    `json:"page"`
	PerPage  int    `json:"per_page"`
	Total    int    `json:"total"`
	Pages    int    `json:"pages"`
	Filtered bool   `json:"filtered,omitempty"`
}

// Response is the v2 success envelope. It reuses api.SuccessResponse semantics
// and adds versioned metadata without altering the shared error envelope.
type Response struct {
	Success bool   `json:"success"`
	Data    any    `json:"data"`
	Meta    Meta   `json:"meta"`
	Message string `json:"message,omitempty"`
}

func writeResponse(w http.ResponseWriter, status int, data any, meta Meta) {
	w.Header().Set(VersionHeader, APIVersion)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = encodeJSON(w, Response{Success: true, Data: data, Meta: meta})
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set(VersionHeader, APIVersion)
	api.WriteError(w, status, code, message)
}
