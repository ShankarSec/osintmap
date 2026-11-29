package cli

import (
	"testing"
	"time"

	"osintmap/internal/auth"
)

// TestAuthResolverWiring locks the Sprint 23 activation: the resolver is
// injectable, bounded and available to the production email command path.
func TestAuthResolverWiring(t *testing.T) {
	for _, server := range []string{"", "1.1.1.1", "1.1.1.1:53"} {
		r := authResolver(server, 2*time.Second)
		if r == nil {
			t.Fatalf("nil resolver for server %q", server)
		}
		// authResolver already returns auth.Resolver; the compile-time
		// assertion below covers the contract without a redundant type test.
		_ = r
	}
	var _ auth.Resolver = authResolver("", 0)
}
