package apiv2

import (
	"log"
	"net/http"
	"strings"
)

// Provider supplies versioned collections from existing OSINTMAP data. It is
// deliberately read-only: v2 has no mutating surface.
type Provider interface {
	Collection(name string) ([]Record, error)
}

// Server serves the /api/v2 tree.
type Server struct {
	Provider Provider
}

// Handler returns an http.Handler for the v2 subtree.
func (s *Server) Handler() http.Handler { return s }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "v2 endpoints are read-only")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v2")
	path = strings.Trim(path, "/")
	switch path {
	case "":
		writeResponse(w, http.StatusOK, map[string]any{"endpoints": Endpoints, "version": APIVersion}, Meta{Version: APIVersion})
		return
	case "openapi.json":
		w.Header().Set(VersionHeader, APIVersion)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = encodeJSON(w, OpenAPISpec())
		return
	case "docs":
		w.Header().Set(VersionHeader, APIVersion)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(SwaggerHTML()))
		return
	case "docs.css":
		w.Header().Set(VersionHeader, APIVersion)
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write([]byte(docsCSS))
		return
	case "docs.js":
		w.Header().Set(VersionHeader, APIVersion)
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(DocsJS()))
		return
	case "health":
		writeResponse(w, http.StatusOK, map[string]any{"status": "ok", "api_version": APIVersion, "read_only": true}, Meta{Version: APIVersion})
		return
	}
	found := false
	for _, e := range Endpoints {
		if e == path {
			found = true
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "unknown v2 endpoint")
		return
	}
	if s.Provider == nil {
		writeError(w, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "data provider is not configured")
		return
	}
	all, err := s.Provider.Collection(path)
	if err != nil {
		// BUG-003: provider errors can contain local filesystem paths and
		// other operational detail. Log the full error server-side and return
		// a fixed, display-safe message to the client.
		log.Printf("apiv2: collection %q failed: %v", path, err)
		writeError(w, http.StatusInternalServerError, "COLLECTION_FAILED", "collection unavailable")
		return
	}
	q := Parse(r)
	data, meta := q.Apply(all)
	writeResponse(w, http.StatusOK, data, meta)
}
