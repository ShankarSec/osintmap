package rbac

import (
	"sort"
	"testing"
)

func TestMatrixGrants(t *testing.T) {
	if !Allows(RoleAdmin, PermUserManage) || !Allows(RoleAdmin, PermAuditRead) {
		t.Fatal("Admin must hold every grant")
	}
	if Allows(RoleViewer, PermNoteCreate) || Allows(RoleViewer, PermScanCreate) || Allows(RoleViewer, PermReportDelete) {
		t.Fatal("Viewer has a write grant")
	}
	if !Allows(RoleViewer, PermReportRead) {
		t.Fatal("Viewer must be able to read reports")
	}
	if !Allows(RoleAnalyst, PermNoteCreate) || !Allows(RoleAnalyst, PermFindingUpdate) {
		t.Fatal("Analyst cannot do triage work")
	}
	if Allows(RoleAnalyst, PermReportDelete) || Allows(RoleAnalyst, PermUserManage) {
		t.Fatal("Analyst has admin grant")
	}
	if !Allows(RoleInvestigator, PermCaseWrite) || !Allows(RoleInvestigator, PermAuditRead) {
		t.Fatal("Investigator needs case and audit access")
	}
	if Allows(RoleInvestigator, PermSettingsWrite) {
		t.Fatal("Investigator has admin grant")
	}
	if Allows(Role("Bogus"), PermReportRead) {
		t.Fatal("unknown role must fail closed")
	}
}

func TestParseRoleAliases(t *testing.T) {
	cases := map[string]Role{
		"Admin": RoleAdmin, "administrator": RoleAdmin, "ADMIN": RoleAdmin,
		"Analyst": RoleAnalyst, "investigator": RoleInvestigator,
		"Auditor": RoleInvestigator, "viewer": RoleViewer,
	}
	for in, want := range cases {
		got, err := ParseRole(in)
		if err != nil || got != want {
			t.Errorf("ParseRole(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseRole("superuser"); err == nil {
		t.Fatal("invalid role accepted")
	}
	if got := NormalizeRole(""); got != RoleAdmin {
		t.Fatalf("empty config role = %q, want Admin", got)
	}
	if got := NormalizeRole("superuser"); got != RoleViewer {
		t.Fatalf("invalid config role = %q, want Viewer", got)
	}
}

func TestPermissionsSortedAndUnique(t *testing.T) {
	for _, r := range []Role{RoleAdmin, RoleAnalyst, RoleInvestigator, RoleViewer} {
		p := Permissions(r)
		if len(p) == 0 || !sort.SliceIsSorted(p, func(i, j int) bool { return p[i] < p[j] }) {
			t.Fatalf("%s permissions unsorted or empty: %v", r, p)
		}
		seen := map[Permission]bool{}
		for _, x := range p {
			if seen[x] {
				t.Fatalf("%s duplicate permission %s", r, x)
			}
			seen[x] = true
		}
	}
	if len(Permissions(RoleViewer)) >= len(Permissions(RoleAdmin)) {
		t.Fatal("role ordering inverted")
	}
}

func TestPermissionsReturnsCopy(t *testing.T) {
	p := Permissions(RoleViewer)
	p[0] = "tampered"
	if Permissions(RoleViewer)[0] == "tampered" {
		t.Fatal("caller mutated the internal matrix")
	}
}
