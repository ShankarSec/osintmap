package scan

import (
	"os"
	"testing"

	"osintmap/internal/collect"
)

// End-to-end tests use httptest servers on 127.0.0.1. Production clients
// created by NewClients have the post-DNS private-address guard enabled; this
// test-only override relaxes it so those fixtures keep working. Guard-specific
// tests live in internal/collect and exercise the production behaviour.
func TestMain(m *testing.M) {
	collect.AllowPrivateDestinationsForTests(true)
	os.Exit(m.Run())
}
