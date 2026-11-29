package domain

import "testing"

func TestPunycodeVectors(t *testing.T) {
	cases := map[string]string{
		"bücher":  "xn--bcher-kva",
		"münchen": "xn--mnchen-3ya",
		"例え":      "xn--r8jz45g",
	}
	for in, want := range cases {
		if got := ToASCII(in); got != want {
			t.Errorf("ToASCII(%q)=%q want %q", in, got, want)
		}
		if back := ToUnicode(want); back != in {
			t.Errorf("ToUnicode(%q)=%q want %q", want, back, in)
		}
	}
}

func TestNormalize(t *testing.T) {
	ok := map[string]string{
		"Example.COM":                 "example.com",
		"https://example.com/a/b?x=1": "example.com",
		"example.com:8443":            "example.com",
		"user@mail.example.org.":      "mail.example.org",
		"bücher.de":                   "xn--bcher-kva.de",
	}
	for in, want := range ok {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("Normalize(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "localhost", "1.2.3.4", "*.example.com", "exa mple.com", "-bad.com"} {
		if _, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) should fail", bad)
		}
	}
}

func TestSplitSLD(t *testing.T) {
	p, s, tld := SplitSLD("a.b.example.co.uk")
	if p != "a.b" || s != "example" || tld != "co.uk" {
		t.Fatalf("got %q %q %q", p, s, tld)
	}
	p, s, tld = SplitSLD("example.com")
	if p != "" || s != "example" || tld != "com" {
		t.Fatalf("got %q %q %q", p, s, tld)
	}
}

func TestSafeDirName(t *testing.T) {
	cases := map[string]string{
		"example.com":      "example.com",
		"con.com":          "_con.com",
		"nul.example.org":  "_nul.example.org",
		"com1.net":         "_com1.net",
		"a/b\\c:d.com":     "a_b_c_d.com",
		"xn--bcher-kva.de": "xn--bcher-kva.de",
	}
	for in, want := range cases {
		if got := SafeDirName(in); got != want {
			t.Errorf("SafeDirName(%q)=%q want %q", in, got, want)
		}
	}
}
