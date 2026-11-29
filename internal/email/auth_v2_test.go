package email

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// authFakeResolver is deliberately independent of internal/auth's test helper
// so this integration test exercises the public Resolver interface only.
type authFakeResolver struct {
	mu  sync.Mutex
	txt map[string][]string
	ip  map[string][]net.IP
}

func (f *authFakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.txt[name]...), nil
}
func (f *authFakeResolver) LookupIP(_ context.Context, _, name string) ([]net.IP, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]net.IP(nil), f.ip[name]...), nil
}
func (f *authFakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, nil
}
func (f *authFakeResolver) LookupAddr(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}

func sprint2Resolver() *authFakeResolver {
	return &authFakeResolver{
		txt: map[string][]string{
			"evil-sender.test":  {"v=spf1 ip4:198.51.100.99 -all"},
			"_dmarc.paypa1.com": {"v=DMARC1; p=none; pct=100"},
		},
		ip: map[string][]net.IP{},
	}
}

func sprint2Fixture(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("..", "..", "testdata", "emails", name)
}

// TestSprint2BackwardCompatibility proves that enabling independent SPF/DMARC
// evaluation does not change the legacy score, reasons, findings or JSON.
func TestSprint2BackwardCompatibility(t *testing.T) {
	for _, name := range []string{
		"clean.eml", "dkim-valid.eml", "dkim-tampered-body.eml", "dkim-tampered-header.eml",
		"not-an-email.eml", "phish-other-campaign.eml", "phish-paypal-1.eml", "phish-paypal-2.eml",
	} {
		t.Run(name, func(t *testing.T) {
			path := sprint2Fixture(t, name)
			legacy := AnalyzeFile(context.Background(), path, Options{})
			modern := AnalyzeFile(context.Background(), path, Options{AuthResolver: sprint2Resolver()})
			if legacy.Score != modern.Score || legacy.Verdict != modern.Verdict {
				t.Fatalf("score/verdict changed: %d/%s -> %d/%s", legacy.Score, legacy.Verdict, modern.Score, modern.Verdict)
			}
			lb, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			mb, err := json.Marshal(modern)
			if err != nil {
				t.Fatal(err)
			}
			// Strip only the additive field for the byte comparison.
			var m map[string]json.RawMessage
			if err := json.Unmarshal(mb, &m); err != nil {
				t.Fatal(err)
			}
			delete(m, "auth_independent")
			delete(m, "analyzed_at")
			mb2, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			var l map[string]json.RawMessage
			if err := json.Unmarshal(lb, &l); err != nil {
				t.Fatal(err)
			}
			delete(l, "analyzed_at")
			lb2, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			if string(lb2) != string(mb2) {
				t.Fatalf("legacy JSON changed for %s\nold=%s\nnew=%s", name, lb2, mb2)
			}
		})
	}
}

// TestSprint2IndependentAuthEmitsFactors exercises the full email → auth →
// shared-scoring path on a real phishing fixture.
func TestSprint2IndependentAuthEmitsFactors(t *testing.T) {
	r := AnalyzeFile(context.Background(), sprint2Fixture(t, "phish-paypal-1.eml"), Options{AuthResolver: sprint2Resolver()})
	if r.AuthIndependent == nil {
		t.Fatal("independent auth assessment was not attached")
	}
	a := r.AuthIndependent
	if a.Assessment == nil || len(a.Assessment.Factors) == 0 {
		t.Fatal("no shared-scoring factors emitted")
	}
	if len(a.Timeline.Rows) < 5 {
		t.Fatalf("timeline too short: %d", len(a.Timeline.Rows))
	}
	codes := map[string]bool{}
	for _, f := range a.Assessment.Factors {
		codes[f.Code] = true
		if f.Severity == "" || f.Confidence == "" || f.Explanation == "" {
			t.Fatalf("incomplete factor: %+v", f)
		}
		for _, e := range f.Evidence {
			if strings.Contains(e.Value, "http://") || strings.Contains(e.Value, "https://") {
				t.Fatalf("evidence must be defanged: %+v", e)
			}
		}
	}
	if !codes["AUTH-SPF-FAIL"] && !codes["AUTH-SPF-NONE"] {
		t.Fatalf("expected an SPF factor, got %v", codes)
	}
}

// TestSprint2NoResolverLeavesFieldAbsent locks the opt-in nature of the change.
func TestSprint2NoResolverLeavesFieldAbsent(t *testing.T) {
	r := AnalyzeFile(context.Background(), sprint2Fixture(t, "clean.eml"), Options{})
	if r.AuthIndependent != nil {
		t.Fatal("independent assessment must be nil without a resolver")
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "auth_independent") {
		t.Fatal("additive JSON field leaked into default report")
	}
}
