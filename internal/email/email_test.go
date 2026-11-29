package email

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/defang"
	"osintmap/internal/evidence"
)

const td = "../../testdata/emails"

var fixedNow = func() time.Time { return time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC) }

func dkimStub(t *testing.T) KeyLookup {
	b, err := os.ReadFile("../../testdata/dkim/selector1._domainkey.signer.test.txt")
	if err != nil {
		t.Fatal(err)
	}
	return func(_ context.Context, name string) ([]string, error) {
		if name == "selector1._domainkey.signer.test" {
			return []string{strings.TrimSpace(string(b))}, nil
		}
		return nil, nil
	}
}

func TestURLCapIsReported(t *testing.T) {
	var b strings.Builder
	b.WriteString("From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: many links\r\n\r\n")
	for i := 0; i < 310; i++ {
		fmt.Fprintf(&b, "http://site%d.example.test/path\r\n", i)
	}
	r := AnalyzeBytes(context.Background(), []byte(b.String()), "many.eml", Options{Now: fixedNow})
	if len(r.URLs) != 300 {
		t.Fatalf("want 300 retained URLs, got %d", len(r.URLs))
	}
	if r.URLsOmitted != 10 {
		t.Fatalf("want 10 omitted URLs reported, got %d", r.URLsOmitted)
	}
}

func analyze(t *testing.T, name string, o Options) *Result {
	t.Helper()
	o.Now = fixedNow
	r := AnalyzeFile(context.Background(), filepath.Join(td, name), o)
	return r
}

func TestCleanMessage(t *testing.T) {
	r := analyze(t, "clean.eml", Options{})
	if r.Verdict != VerdictClean || r.Score >= SuspiciousFrom {
		t.Fatalf("clean mail flagged: %d %v", r.Score, r.Reasons)
	}
	if r.Auth.SPF != "pass" || r.Auth.DKIM != "pass" || r.Auth.DMARC != "pass" {
		t.Fatalf("auth: %+v", r.Auth)
	}
	if r.SendingIP != "203[.]0[.]113[.]25" {
		t.Fatalf("ip %q", r.SendingIP)
	}
}

func TestPhishingMessage(t *testing.T) {
	r := analyze(t, "phish-paypal-1.eml", Options{})
	if r.Verdict != VerdictPhishing || r.Score < PhishingFrom {
		t.Fatalf("expected phishing, got %d %s", r.Score, r.Verdict)
	}
	want := []string{"look-alike", "impersonates brand", "Reply-To", "Return-Path", "SPF failed", "DMARC failed",
		"double file extension", "link text shows a different destination", "HTML form posts"}
	all := ""
	for _, x := range r.Reasons {
		all += x.Text + "\n"
	}
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("missing reason %q in:\n%s", w, all)
		}
	}
	// private hop 10.0.0.5 must not be chosen; the public one is
	if r.SendingIP != "198[.]51[.]100[.]77" {
		t.Fatalf("sending ip %q", r.SendingIP)
	}
	// attachment hashed, never stored
	if len(r.Attachments) != 1 || len(r.Attachments[0].SHA256) != 64 || r.Attachments[0].Size < 100 {
		t.Fatalf("attachment: %+v", r.Attachments)
	}
	// every category respects its cap
	if r.Score > 100 {
		t.Fatal("score above 100")
	}
}

func TestNoRawIndicatorsInResult(t *testing.T) {
	for _, f := range []string{"phish-paypal-1.eml", "phish-paypal-2.eml", "phish-other-campaign.eml", "clean.eml"} {
		r := analyze(t, f, Options{})
		b, _ := json.Marshal(r)
		s := string(b)
		for _, bad := range []string{"http://", "https://", "198.51.100.", "192.0.2.", "evil-sender.test", "evil-redirect.test", "paypa1.com", "other-bad.test", "@gmail.com"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s: raw indicator %q leaked into result JSON", f, bad)
			}
		}
		if !defang.IsDefanged(s) {
			t.Errorf("%s: live URL in result", f)
		}
	}
}

func TestBadMessages(t *testing.T) {
	r := analyze(t, "not-an-email.eml", Options{})
	if r.Error == "" {
		t.Fatal("expected parse error")
	}
	if r := AnalyzeFile(context.Background(), "/nonexistent.eml", Options{}); r.Error == "" {
		t.Fatal("expected error")
	}
	// directory is not a message
	if r := AnalyzeFile(context.Background(), t.TempDir(), Options{}); r.Error == "" {
		t.Fatal("directory accepted")
	}
}

func TestDKIM(t *testing.T) {
	o := Options{DKIMLookup: dkimStub(t)}
	r := analyze(t, "dkim-valid.eml", o)
	if len(r.Auth.DKIMChecked) != 1 || r.Auth.DKIMChecked[0].Result != "pass" || !r.Auth.DKIMChecked[0].AlignedWithFrom {
		t.Fatalf("valid signature rejected: %+v", r.Auth.DKIMChecked)
	}
	for _, f := range []string{"dkim-tampered-body.eml", "dkim-tampered-header.eml"} {
		r := analyze(t, f, o)
		if len(r.Auth.DKIMChecked) != 1 || r.Auth.DKIMChecked[0].Result != "fail" {
			t.Fatalf("%s: tampering not detected: %+v", f, r.Auth.DKIMChecked)
		}
		if r.Score == 0 {
			t.Fatalf("%s: failure not scored", f)
		}
	}
	// unknown selector -> permerror, not pass
	noKey := Options{DKIMLookup: func(context.Context, string) ([]string, error) { return nil, nil }}
	if r := analyze(t, "dkim-valid.eml", noKey); r.Auth.DKIMChecked[0].Result != "permerror" {
		t.Fatalf("%+v", r.Auth.DKIMChecked)
	}
	// DNS failure -> temperror
	tmp := Options{DKIMLookup: func(context.Context, string) ([]string, error) { return nil, fmt.Errorf("timeout") }}
	if r := analyze(t, "dkim-valid.eml", tmp); r.Auth.DKIMChecked[0].Result != "temperror" {
		t.Fatalf("%+v", r.Auth.DKIMChecked)
	}
}

func TestAuthResultsParsing(t *testing.T) {
	a := ParseAuthResults([]string{"mx.google.com; dkim=pass (test) header.i=@a.test; spf=softfail (domain) smtp.mailfrom=x; dmarc=fail (p=REJECT) header.from=a.test"}, nil)
	if a.SPF != "softfail" || a.DKIM != "pass" || a.DMARC != "fail" || a.ARServer != "mx.google.com" {
		t.Fatalf("%+v", a)
	}
	// only the topmost header counts: a forged lower one must not override
	a = ParseAuthResults([]string{"mx.real.test; spf=fail", "forged.test; spf=pass"}, nil)
	if a.SPF != "fail" {
		t.Fatalf("%+v", a)
	}
	if a := ParseAuthResults(nil, []string{"pass (google.com: ok)"}); a.SPF != "pass" {
		t.Fatalf("%+v", a)
	}
}

func TestAttachmentCapAndStreaming(t *testing.T) {
	big := make([]byte, 3<<20)
	for i := range big {
		big[i] = byte(i)
	}
	enc := base64.StdEncoding.EncodeToString(big)
	var lines []string
	for len(enc) > 76 {
		lines = append(lines, enc[:76])
		enc = enc[76:]
	}
	lines = append(lines, enc)
	msg := "From: a@x.test\r\nTo: b@y.test\r\nSubject: big\r\nMessage-ID: <1@x>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/zip; name=\"data.zip\"\r\nContent-Disposition: attachment; filename=\"data.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		strings.Join(lines, "\r\n") + "\r\n--B--\r\n"
	// cap 1 MB: must be skipped, not hashed
	r := AnalyzeBytes(context.Background(), []byte(msg), "big.eml", Options{MaxAttachmentBytes: 1 << 20, Now: fixedNow})
	a := r.Attachments[0]
	if a.SHA256 != "" || !strings.Contains(a.Skipped, "cap") {
		t.Fatalf("oversize attachment was hashed: %+v", a)
	}
	// cap 10 MB: hashed and equals the real digest
	r = AnalyzeBytes(context.Background(), []byte(msg), "big.eml", Options{MaxAttachmentBytes: 10 << 20, Now: fixedNow})
	a = r.Attachments[0]
	want := evidence.Hash(big)
	if a.SHA256 != want || a.Size != int64(len(big)) {
		t.Fatalf("hash mismatch %s vs %s (size %d)", a.SHA256, want, a.Size)
	}
	// whole-message size guard
	p := filepath.Join(t.TempDir(), "huge.eml")
	f, _ := os.Create(p)
	f.Truncate(200 << 20)
	f.Close()
	if r := AnalyzeFile(context.Background(), p, Options{MaxAttachmentBytes: 1 << 20}); r.Error == "" {
		t.Fatal("oversized message accepted")
	}
}

func TestHostileMIME(t *testing.T) {
	// deeply nested multipart must stop, not recurse forever
	msg := "From: a@x.test\r\nSubject: nest\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n"
	for i := 0; i < 40; i++ {
		msg += fmt.Sprintf("--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n", i, i+1)
	}
	r := AnalyzeBytes(context.Background(), []byte(msg), "nest.eml", Options{Now: fixedNow})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	found := false
	for _, x := range r.Reasons {
		if strings.Contains(x.Text, "nesting too deep") {
			found = true
		}
	}
	if !found {
		t.Fatalf("limit not reported: %+v", r.Reasons)
	}
}

func TestClusteringDeterministic(t *testing.T) {
	var paths []string
	for _, f := range []string{"phish-paypal-1.eml", "phish-paypal-2.eml", "phish-other-campaign.eml", "clean.eml", "not-an-email.eml"} {
		paths = append(paths, filepath.Join(td, f))
	}
	run := func(ps []string) ([]*Result, []Campaign) {
		rs := AnalyzeAll(context.Background(), ps, 4, Options{Now: fixedNow}, nil)
		return rs, Cluster(rs)
	}
	rs, cs := run(paths)
	if len(cs) != 1 || cs[0].Size != 2 {
		t.Fatalf("expected one 2-email campaign, got %+v", cs)
	}
	types := map[string]bool{}
	for _, s := range cs[0].Shared {
		types[s.Type] = true
	}
	if !types["ip"] || !types["rp-domain"] || !types["url-domain"] {
		t.Fatalf("shared indicators: %+v", cs[0].Shared)
	}
	// reverse input order -> identical campaign IDs and members
	rev := []string{}
	for i := len(paths) - 1; i >= 0; i-- {
		rev = append(rev, paths[i])
	}
	_, cs2 := run(rev)
	b1, _ := json.Marshal(cs)
	b2, _ := json.Marshal(cs2)
	if string(b1) != string(b2) {
		t.Fatalf("clustering depends on input order:\n%s\n%s", b1, b2)
	}
	for _, r := range rs {
		if r.Campaign != "" && r.Campaign != cs[0].ID {
			t.Fatal("wrong campaign id")
		}
	}
}

func TestFindEMLAndBatchBounds(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	data, _ := os.ReadFile(filepath.Join(td, "clean.eml"))
	for i := 0; i < 30; i++ {
		d := dir
		if i%2 == 0 {
			d = filepath.Join(dir, "sub")
		}
		os.WriteFile(filepath.Join(d, fmt.Sprintf("m%d.eml", i)), append(data, []byte(fmt.Sprintf("\r\nunique %d", i))...), 0o644)
	}
	os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("x"), 0o644)
	if ps, _ := FindEML(dir, false); len(ps) != 15 {
		t.Fatalf("non-recursive found %d", len(ps))
	}
	ps, _ := FindEML(dir, true)
	if len(ps) != 30 {
		t.Fatalf("recursive found %d", len(ps))
	}
	rs := AnalyzeAll(context.Background(), ps, 8, Options{Now: fixedNow}, nil)
	if len(rs) != 30 {
		t.Fatalf("got %d", len(rs))
	}
	// cancelled context never hangs
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	AnalyzeAll(ctx, ps, 8, Options{}, nil)
}

func TestBundleOutput(t *testing.T) {
	ps, _ := FindEML(td, false)
	rs := AnalyzeAll(context.Background(), ps, 4, Options{Now: fixedNow}, nil)
	b := &Bundle{Tool: "test", Generated: time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC), Input: td, MinScore: 0, All: rs, Campaigns: Cluster(rs)}
	dir, err := WriteBundle(t.TempDir(), b)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"summary.txt", "summary.html", "summary.pdf", "iocs.csv", "campaigns.json", "evidence.json", "SHA256SUMS.txt"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s", f)
		}
	}
	if res, err := evidence.Verify(dir); err != nil || !res.Clean() {
		t.Fatalf("verify: %+v %v", res, err)
	}
	details, _ := filepath.Glob(filepath.Join(dir, "emails", "*.html"))
	if len(details) < 4 {
		t.Fatalf("detail pages: %d", len(details))
	}
	// nothing live anywhere in the bundle
	filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if d.IsDir() || strings.HasSuffix(p, ".pdf") || strings.HasSuffix(p, "SHA256SUMS.txt") {
			return nil
		}
		raw, _ := os.ReadFile(p)
		s := string(raw)
		for _, bad := range []string{"http://", "https://198", "198.51.100.", "evil-sender.test", "evil-redirect.test", "paypa1.com", "other-bad.test"} {
			// the HTML CSP meta and schema URLs contain none of these
			if strings.Contains(s, bad) {
				t.Errorf("%s contains raw %q", filepath.Base(p), bad)
			}
		}
		return nil
	})
	csvb, _ := os.ReadFile(filepath.Join(dir, "iocs.csv"))
	if !strings.Contains(string(csvb), "hxxp[:]//198[.]51[.]100[.]9") || !strings.Contains(string(csvb), "sha256") {
		t.Fatalf("iocs.csv incomplete:\n%s", csvb)
	}
}

func TestCSVInjectionNeutralised(t *testing.T) {
	if csvSafe("=cmd|' /C calc'!A0") != "'=cmd|' /C calc'!A0" || csvSafe("ok") != "ok" {
		t.Fatal("csvSafe")
	}
}

func TestHTMLEscapesSubject(t *testing.T) {
	msg := "From: a@x.test\r\nSubject: <script>alert(1)</script> \"quoted\"\r\nMessage-ID: <1@x>\r\n\r\nbody\r\n"
	r := AnalyzeBytes(context.Background(), []byte(msg), "x.eml", Options{Now: fixedNow})
	b := &Bundle{Tool: "t", Generated: fixedNow(), MinScore: 0, All: []*Result{r}}
	dir, err := WriteBundle(t.TempDir(), b)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"summary.html", filepath.Join("emails", r.ID+".html")} {
		raw, _ := os.ReadFile(filepath.Join(dir, f))
		if strings.Contains(string(raw), "<script>alert") {
			t.Fatalf("%s: XSS", f)
		}
	}
}

func TestNormalizeSubject(t *testing.T) {
	if NormalizeSubject("RE: Fwd: Invoice 20261   Overdue") != "invoice # overdue" {
		t.Fatal(NormalizeSubject("RE: Fwd: Invoice 20261   Overdue"))
	}
}

func TestIPHostsAreNotTruncatedIntoDomains(t *testing.T) {
	if registrable("198.51.100.9") != "198.51.100.9" || registrable("a.b.example.co.uk") != "example.co.uk" {
		t.Fatal(registrable("198.51.100.9"), registrable("a.b.example.co.uk"))
	}
	r := analyze(t, "phish-paypal-1.eml", Options{})
	for _, ind := range r.Indicators {
		if ind.Type == "url-domain" && ind.Value == "100[.]9" {
			t.Fatal("IP truncated to 100.9")
		}
	}
}
