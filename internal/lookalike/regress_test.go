package lookalike

import (
	"context"
	"testing"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/evidence"
	"osintmap/internal/logger"
	"osintmap/internal/model"
)

// BUG-016: one shared NS or IP (CDN / DNS host) must not mark a look-alike as owned.
func TestOwnershipNeedsStrongEvidence(t *testing.T) {
	own := []string{"ns1.cloudflare.com"}
	ownIP := []string{"104.16.1.1"}
	if o, b := classifyOwnership("example.com", []string{"ns1.cloudflare.com"}, []string{"9.9.9.9"}, own, ownIP); o || len(b) == 0 {
		t.Errorf("shared DNS provider alone: owned=%v basis=%v", o, b)
	}
	if o, b := classifyOwnership("example.com", []string{"ns.evil.test"}, []string{"104.16.1.1"}, own, ownIP); o || len(b) == 0 {
		t.Errorf("shared CDN IP alone: owned=%v basis=%v", o, b)
	}
	if o, _ := classifyOwnership("example.com", []string{"ns1.cloudflare.com"}, []string{"104.16.1.1"}, own, ownIP); !o {
		t.Error("two independent signals should be likely-owned")
	}
	ownZone := []string{"ns1.example.com"}
	if o, _ := classifyOwnership("example.com", []string{"ns1.example.com"}, nil, ownZone, nil); !o {
		t.Error("target-run name server should be likely-owned")
	}
	if o, b := classifyOwnership("example.com", []string{"ns.evil.test"}, []string{"1.2.3.4"}, own, ownIP); o || b != nil {
		t.Errorf("no overlap: %v %v", o, b)
	}
}

type rewriter struct{ fake }

func (r *rewriter) LookupHost(_ context.Context, h string) ([]string, error) {
	return []string{"203.0.113.9"}, nil // ISP-style: everything resolves
}

// BUG-040 (interpreted from the README note on NXDOMAIN-rewriting resolvers):
// a control name under .invalid must not resolve; if it does, say so.
func TestRewriteControlProbe(t *testing.T) {
	run := func(r collect.Resolver) *model.LookalikeScan {
		ev := evidence.NewLog()
		s, err := Run(context.Background(), Deps{
			DNS: &collect.DNS{R: r, Timeout: time.Second, Log: ev}, Log: logger.NewWriter(logger.Quiet, nil, nil),
			Evidence: ev, Workers: 4, Tool: "t",
		}, Options{Domain: "example.com", Max: 5, OwnNS: []string{"x"}, OwnIPs: []string{"1.1.1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if !run(&rewriter{}).ResolverRewritesNXDOMAIN {
		t.Error("rewriting resolver not detected")
	}
	if run(&fake{registered: map[string]bool{}}).ResolverRewritesNXDOMAIN {
		t.Error("honest resolver flagged")
	}
}
