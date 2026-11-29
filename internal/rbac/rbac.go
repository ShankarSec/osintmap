package rbac

import (
	"fmt"
	"sort"
	"strings"
)

// Role is a server-configured local profile. It is deliberately not read from
// any request property.
type Role string

const (
	RoleAdmin        Role = "Admin"
	RoleAnalyst      Role = "Analyst"
	RoleInvestigator Role = "Investigator"
	RoleViewer       Role = "Viewer"
)

var allRoles = []Role{RoleAdmin, RoleAnalyst, RoleInvestigator, RoleViewer}

// readPerms are shared by every role.
var readPerms = []Permission{
	PermReportRead, PermAssetRead, PermFindingRead, PermEvidenceRead,
	PermTimelineRead, PermSearchRead, PermDashboardRead, PermScanRead,
}

var analystPerms = []Permission{
	PermNoteCreate, PermFindingUpdate, PermExportCreate,
	PermScanCreate, PermCorrelationRun,
}

var investigatorPerms = []Permission{
	PermCaseRead, PermCaseWrite, PermAuditRead, PermInvestigationLock,
}

var adminPerms = []Permission{
	PermReportDelete, PermPluginManage, PermUserManage, PermSettingsWrite,
}

// matrix is the single source of truth. Unknown roles have no grants at all.
var matrix = map[Role]map[Permission]bool{
	RoleAdmin:        build(RoleAdmin, readPerms, analystPerms, investigatorPerms, adminPerms),
	RoleAnalyst:      build(RoleAnalyst, readPerms, analystPerms),
	RoleInvestigator: build(RoleInvestigator, readPerms, analystPerms, investigatorPerms),
	RoleViewer:       build(RoleViewer, readPerms),
}

func build(_ Role, groups ...[]Permission) map[Permission]bool {
	out := map[Permission]bool{}
	for _, g := range groups {
		for _, p := range g {
			out[p] = true
		}
	}
	return out
}

// Valid reports whether r is one of the four defined roles.
func (r Role) Valid() bool {
	_, ok := matrix[r]
	return ok
}

// ParseRole accepts the four canonical names case-insensitively plus the two
// legacy names used by earlier builds ("Administrator" -> Admin,
// "Auditor" -> Investigator so audit:read is retained). Invalid values are an
// error; callers must fail closed.
func ParseRole(s string) (Role, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "admin", "administrator":
		return RoleAdmin, nil
	case "analyst":
		return RoleAnalyst, nil
	case "investigator", "auditor":
		return RoleInvestigator, nil
	case "viewer":
		return RoleViewer, nil
	default:
		return "", fmt.Errorf("unknown role %q", s)
	}
}

// NormalizeRole is for server configuration. Empty means the local
// single-user default (Admin); any other unrecognised value fails closed to
// Viewer. It must never be applied to request-controlled input.
func NormalizeRole(s string) Role {
	if strings.TrimSpace(s) == "" {
		return RoleAdmin
	}
	r, err := ParseRole(s)
	if err != nil {
		return RoleViewer
	}
	return r
}

// Allows is the single authorisation decision used by middleware and handlers.
func Allows(role Role, p Permission) bool {
	return matrix[role][p]
}

// Permissions returns a sorted copy of the grants for role.
func Permissions(role Role) []Permission {
	out := make([]Permission, 0, len(matrix[role]))
	for p, ok := range matrix[role] {
		if ok {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// RoleNames returns the canonical role names in display order.
func RoleNames() []string {
	out := make([]string, 0, len(allRoles))
	for _, r := range allRoles {
		out = append(out, string(r))
	}
	return out
}
