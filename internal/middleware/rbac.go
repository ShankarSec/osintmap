// Package middleware provides the central authorisation gate. The role is
// taken exclusively from the request context populated by the server from its
// own configuration. Request headers are never consulted, which removes the
// client-controlled privilege elevation present in earlier builds.
package middleware

import (
	"context"
	"net/http"

	"osintmap/internal/api"
	"osintmap/internal/rbac"
)

type roleKey struct{}

// WithRole attaches a server-resolved role to the request.
func WithRole(r *http.Request, role rbac.Role) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), roleKey{}, role))
}

// RoleFrom returns the server-resolved role. No role is ever inferred from
// headers, query parameters or cookies.
func RoleFrom(r *http.Request) rbac.Role {
	if r == nil {
		return rbac.RoleViewer
	}
	role, ok := r.Context().Value(roleKey{}).(rbac.Role)
	if !ok || !role.Valid() {
		return rbac.RoleViewer
	}
	return role
}

// Require denies the request when the configured role lacks perm. The denial
// uses the shared error envelope so it is indistinguishable from other API
// failures to a client that tries to probe permissions.
func Require(perm rbac.Permission, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rbac.Allows(RoleFrom(r), perm) {
			api.WriteError(w, http.StatusForbidden, api.CodeForbidden, "permission denied: "+string(perm))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireForMethod applies readPerm to GET/HEAD and writePerm to every
// mutating method. This is required for shared paths such as /api/scan and
// /api/notes, where a read grant must never authorise a write.
func RequireForMethod(readPerm, writePerm rbac.Permission, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		perm := readPerm
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			perm = writePerm
		}
		if !rbac.Allows(RoleFrom(r), perm) {
			api.WriteError(w, http.StatusForbidden, api.CodeForbidden, "permission denied: "+string(perm))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireAny allows the request when the role holds at least one of perms.
func RequireAny(next http.Handler, perms ...rbac.Permission) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := RoleFrom(r)
		for _, p := range perms {
			if rbac.Allows(role, p) {
				next.ServeHTTP(w, r)
				return
			}
		}
		api.WriteError(w, http.StatusForbidden, api.CodeForbidden, "permission denied")
	})
}
