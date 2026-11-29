package collect

import (
	"net/url"
	"testing"
)

// FuzzValidateRequestURL covers hostile URL strings reaching the SSRF guard.
func FuzzValidateRequestURL(f *testing.F) {
	for _, s := range []string{
		"https://rdap.org/domain/example.com",
		"http://127.0.0.1:8080/",
		"file:///etc/passwd",
		"http://[::1]/",
		"javascript:alert(1)",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			t.Skip()
		}
		u, err := url.Parse(s)
		if err != nil {
			return
		}
		// Must never panic, and must never accept a non-HTTP(S) scheme.
		_ = validateRequestURL(u, true)
		if err := validateRequestURL(u, false); err == nil {
			if u.Scheme != "http" && u.Scheme != "https" {
				t.Fatalf("accepted scheme %q", u.Scheme)
			}
		}
	})
}
