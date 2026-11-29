package collect

import (
	"os"
	"testing"
)

// Most tests talk to httptest servers on 127.0.0.1, so the public-address
// guards are relaxed for the package; tests of the guards switch them back on.
func TestMain(m *testing.M) {
	probeAllowPrivate, allowPrivateRedirects = true, true
	os.Exit(m.Run())
}
