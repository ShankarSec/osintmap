package securityaudit

import (
	"strings"
	"testing"
)

func TestAuditControlsPass(t *testing.T) {
	r := Run()
	if len(r.Checks) < 8 || r.Failed != 0 || !r.Clean() {
		t.Fatalf("audit failed: %+v", r)
	}
	for _, c := range r.Checks {
		if c.ID == "" || c.Name == "" || c.Evidence == "" {
			t.Fatalf("incomplete check: %+v", c)
		}
	}
}

func TestTalksAboutRealControls(t *testing.T) {
	r := Run()
	ids := map[string]bool{}
	for _, c := range r.Checks {
		ids[c.ID] = true
	}
	for _, want := range []string{"RBAC-01", "API-01", "EVID-01", "CASE-01", "CASE-02", "INPUT-01", "INJ-01"} {
		if !ids[want] {
			t.Fatalf("missing control %s", want)
		}
	}
	if strings.TrimSpace(r.Checks[0].Status) == "" {
		t.Fatal("status missing")
	}
}
