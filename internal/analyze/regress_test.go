package analyze

import (
	"testing"
	"time"

	"osintmap/internal/model"
)

var regNow = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)

func regSnap(ap model.Apex) *model.Snapshot {
	return &model.Snapshot{Domain: "example.com", Apex: ap,
		Assets: []model.Asset{{Name: "example.com", Type: "apex", Alive: true}}}
}

// BUG-088
func TestWildcardUnknownFinding(t *testing.T) {
	fs := Findings(regSnap(model.Apex{NS: []string{"ns1.example.net"}, WildcardUnknown: true}), regNow)
	if !has(fs, model.SevInfo, "Wildcard DNS could not be tested") {
		t.Fatalf("missing finding: %+v", fs)
	}
}

// BUG-091: a failed RDAP lookup is reported, not silently omitted.
func TestRDAPFailureFinding(t *testing.T) {
	fs := Findings(regSnap(model.Apex{NS: []string{"ns1.example.net"}, RDAPError: "HTTP 503"}), regNow)
	if !has(fs, model.SevInfo, "RDAP) unavailable") {
		t.Fatalf("missing finding: %+v", fs)
	}
}

// BUG-093: a null MX (RFC 7505) means "no mail", so no-SPF is not escalated.
func TestNullMXDoesNotEscalate(t *testing.T) {
	fs := Findings(regSnap(model.Apex{NS: []string{"ns1.example.net"}, MX: []string{"0 "}}), regNow)
	if has(fs, model.SevMedium, "No SPF record") {
		t.Fatal("null MX must not count as a mail server")
	}
	fs = Findings(regSnap(model.Apex{NS: []string{"ns1.example.net"}, MX: []string{"10 mail.example.com"}}), regNow)
	if !has(fs, model.SevMedium, "No SPF record") {
		t.Fatal("real MX must still escalate")
	}
}
