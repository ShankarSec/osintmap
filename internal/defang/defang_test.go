package defang

import (
	"strings"
	"testing"
)

func TestURLAndDomain(t *testing.T) {
	got := URL("https://evil.example/login?next=http://x.test")
	if !strings.HasPrefix(got, "hxxps[:]//evil[.]example/login") || strings.Contains(got, "http://") {
		t.Fatalf("bad: %s", got)
	}
	if got := Domain("a.b.example.com"); got != "a[.]b[.]example[.]com" {
		t.Fatal(got)
	}
	if got := Domain(Domain("a.com")); got != "a[.]com" {
		t.Fatalf("not idempotent: %s", got)
	}
	if got := Domain("203.0.113.7"); got != "203[.]0[.]113[.]7" {
		t.Fatal(got)
	}
	if Refang(URL("http://a.test/x")) != "http://a.test/x" {
		t.Fatal("refang round trip")
	}
}

func TestTextNeverLeavesLiveURL(t *testing.T) {
	in := "Click https://paypa1-secure.example/login or visit evil.example now from 198.51.100.4, also ftp://f.test/x"
	out := Text(in)
	if !IsDefanged(out) || strings.Contains(out, "evil.example") || strings.Contains(out, "198.51") || strings.Contains(out, "https://") {
		t.Fatalf("leak: %s", out)
	}
}

func TestExtractURLs(t *testing.T) {
	got := ExtractURLs(`see <a href="http://a.test/x">http://a.test/x</a>, and https://b.test/y.`)
	if len(got) != 2 || got[0] != "http://a.test/x" || got[1] != "https://b.test/y" {
		t.Fatalf("%v", got)
	}
}
