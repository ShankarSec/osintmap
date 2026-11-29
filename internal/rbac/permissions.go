// Package rbac holds the local role model and the server-side permission
// matrix. Roles come from server configuration only — never from an HTTP
// header, a cookie set by script, or a value chosen in the browser.
package rbac

// Permission is an atomic grant in "resource:action" form.
type Permission string

const (
	PermReportRead        Permission = "report:read"
	PermAssetRead         Permission = "asset:read"
	PermFindingRead       Permission = "finding:read"
	PermEvidenceRead      Permission = "evidence:read"
	PermTimelineRead      Permission = "timeline:read"
	PermSearchRead        Permission = "search:read"
	PermDashboardRead     Permission = "dashboard:read"
	PermScanRead          Permission = "scan:read"
	PermCaseRead          Permission = "case:read"
	PermCaseWrite         Permission = "case:write"
	PermAuditRead         Permission = "audit:read"
	PermNoteCreate        Permission = "note:create"
	PermFindingUpdate     Permission = "finding:update"
	PermExportCreate      Permission = "export:create"
	PermScanCreate        Permission = "scan:create"
	PermCorrelationRun    Permission = "correlation:run"
	PermInvestigationLock Permission = "investigation:lock"
	PermReportDelete      Permission = "report:delete"
	PermPluginManage      Permission = "plugin:manage"
	PermUserManage        Permission = "user:manage"
	PermSettingsWrite     Permission = "settings:write"
)

// AllPermissions is the complete, ordered permission catalogue. It is used by
// tests and by /api/me so the UI can never invent a grant.
var AllPermissions = []Permission{
	PermReportRead, PermAssetRead, PermFindingRead, PermEvidenceRead,
	PermTimelineRead, PermSearchRead, PermDashboardRead, PermScanRead,
	PermCaseRead, PermCaseWrite, PermAuditRead, PermNoteCreate,
	PermFindingUpdate, PermExportCreate, PermScanCreate, PermCorrelationRun,
	PermInvestigationLock, PermReportDelete, PermPluginManage, PermUserManage,
	PermSettingsWrite,
}
