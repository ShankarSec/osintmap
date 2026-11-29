package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"osintmap/internal/api"
	"osintmap/internal/rbac"
)

func TestRequireUsesContextNotHeader(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	h := Require(rbac.PermUserManage, http.HandlerFunc(ok))

	// A Viewer request that claims Administrator in a header must be denied.
	r := httptest.NewRequest(http.MethodPost, "/api/report", nil)
	r.Header.Set("X-OSINTMAP-ROLE", "Administrator")
	r.Header.Set("X-Role", "Admin")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, WithRole(r, rbac.RoleViewer))
	if w.Code != http.StatusForbidden {
		t.Fatalf("header elevated privilege: %d", w.Code)
	}
	var errBody api.ErrorResponse
	if err := decode(w, &errBody); err != nil || errBody.ErrorCode != api.CodeForbidden || errBody.Success {
		t.Fatalf("bad denial envelope: %+v %v", errBody, err)
	}

	// Admin from server context is allowed.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, WithRole(httptest.NewRequest(http.MethodPost, "/api/report", nil), rbac.RoleAdmin))
	if w.Code != http.StatusNoContent {
		t.Fatalf("admin denied: %d", w.Code)
	}
}

func TestMissingRoleFailsClosed(t *testing.T) {
	h := Require(rbac.PermNoteCreate, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/report", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing role allowed: %d", w.Code)
	}
	if RoleFrom(nil) != rbac.RoleViewer {
		t.Fatal("nil request should resolve to Viewer")
	}
}

func TestRequireForMethod(t *testing.T) {
	h := RequireForMethod(rbac.PermReportRead, rbac.PermNoteCreate,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	// Viewer may read the shared notes path but may not post to it.
	for _, tc := range []struct {
		method string
		code   int
	}{
		{http.MethodGet, http.StatusOK},
		{http.MethodPost, http.StatusForbidden},
	} {
		r := WithRole(httptest.NewRequest(tc.method, "/api/notes", nil), rbac.RoleViewer)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%s Viewer -> %d, want %d", tc.method, w.Code, tc.code)
		}
	}

	for _, tc := range []struct {
		method string
		code   int
	}{
		{http.MethodGet, http.StatusOK},
		{http.MethodPost, http.StatusOK},
	} {
		r := WithRole(httptest.NewRequest(tc.method, "/api/notes", nil), rbac.RoleAnalyst)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%s Analyst -> %d, want %d", tc.method, w.Code, tc.code)
		}
	}
}

func decode(r *httptest.ResponseRecorder, dst any) error {
	return json.NewDecoder(r.Body).Decode(dst)
}
