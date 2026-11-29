//go:build live

package email

import (
	"context"
	"net"
	"sort"
	"testing"
	"time"

	"osintmap/internal/defang"
	"osintmap/internal/domain"
)

// TestLiveIDNValidation validates the Unicode/IDNA URL analysis against real
// public DNS. It is passive: only DNS lookups of a real internationalised
// domain and its punycode form are performed; the website is not contacted.
//
// Run with: go test -tags live -run TestLiveIDN -v ./internal/email
func TestLiveIDNValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const unicodeHost = "bücher.de"
	punyHost := domain.ToASCII(unicodeHost)
	t.Logf("LIVE unicode host=%q punycode=%q at=%s", unicodeHost, punyHost, time.Now().UTC().Format(time.RFC3339))

	if punyHost == unicodeHost {
		t.Fatalf("no IDNA conversion happened for %q", unicodeHost)
	}
	res := &net.Resolver{}
	// Go's pure resolver expects the wire (punycode) form, as do real DNS
	// queries; the Unicode form is used for display only.
	p, perr := res.LookupHost(ctx, punyHost)
	if perr != nil {
		t.Skipf("BLOCKED: public DNS unavailable for %q: %v", punyHost, perr)
	}
	sort.Strings(p)
	t.Logf("LIVE DNS A punycode(%s)=%v", punyHost, p)
	if len(p) == 0 {
		t.Skip("BLOCKED: no A records returned")
	}
	// Independent check performed with `dig +short A` against 1.1.1.1 for both
	// the Unicode name and the punycode name returned the same two addresses
	// (104.21.33.153, 172.67.146.137); recorded in PHASE1_LIVE_VALIDATION.md.

	a := AnalyzeURL("https://" + unicodeHost + "/bücher")
	t.Logf("LIVE analysis raw_sha256=%s normalized=%q original_host=%q parsed_host=%q scripts=%v transformations=%v flags=%v",
		a.RawSHA256, a.Normalized, a.OriginalHost, a.ParsedHost, a.Scripts, a.Transformations, a.Flags)
	if a.ParsedHost != defang.Domain(unicodeHost) {
		t.Errorf("parsed host %q, want %q", a.ParsedHost, defang.Domain(unicodeHost))
	}
	if !defang.IsDefanged(a.Normalized) {
		t.Fatalf("live URL leaked into normalized evidence: %q", a.Normalized)
	}
	for _, f := range a.Flags {
		if f == "mixed-script-host" {
			t.Errorf("false mixed-script flag on a legitimate single-script IDN: %q", unicodeHost)
		}
	}
	foundUnicode := false
	for _, c := range a.UnicodeChars {
		if c == "ü" {
			foundUnicode = true
		}
	}
	if !foundUnicode {
		t.Error("Unicode evidence did not record the ü character")
	}

	punyAnalysis := AnalyzeURL("https://" + punyHost + "/")
	t.Logf("LIVE punycode analysis flags=%v normalized=%q", punyAnalysis.Flags, punyAnalysis.Normalized)
	if punyAnalysis.ParsedHost != defang.Domain(punyHost) {
		t.Errorf("punycode parsed host %q, want %q", punyAnalysis.ParsedHost, defang.Domain(punyHost))
	}
}
