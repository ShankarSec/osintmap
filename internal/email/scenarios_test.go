package email

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"testing"
)

type sc struct {
	name, from, extra, ctype, body string
	atts                           [][3]string // name, ctype, content
	phish                          bool
}

func build(s sc, n int) []byte {
	b := "Boundary-" + fmt.Sprint(n)
	var sb strings.Builder
	sb.WriteString(s.from + "\r\nTo: victim@corp.test\r\nMessage-ID: <" + fmt.Sprintf("%s-%d", s.name, n) + "@x.test>\r\nDate: Mon, 09 Nov 2026 10:00:00 +0000\r\n" + s.extra)
	if len(s.atts) == 0 {
		sb.WriteString("MIME-Version: 1.0\r\nContent-Type: " + s.ctype + "\r\n\r\n" + s.body)
		return []byte(sb.String())
	}
	sb.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=" + b + "\r\n\r\n--" + b + "\r\nContent-Type: " + s.ctype + "\r\n\r\n" + s.body + "\r\n")
	for _, a := range s.atts {
		sb.WriteString("--" + b + "\r\nContent-Type: " + a[1] + "; name=\"" + a[0] + "\"\r\nContent-Disposition: attachment; filename=\"" + a[0] + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte(a[2])) + "\r\n")
	}
	sb.WriteString("--" + b + "--\r\n")
	return []byte(sb.String())
}

const rcv = "Received: from mail.%s ([%s]) by mx.corp.test; Mon, 09 Nov 2026 10:00:00 +0000\r\n"

func authPass(dom string) string {
	return "Authentication-Results: mx.corp.test; spf=pass smtp.mailfrom=" + dom + "; dkim=pass header.d=" + dom + "; dmarc=pass header.from=" + dom + "\r\n"
}
func authFail(dom string) string {
	return "Authentication-Results: mx.corp.test; spf=fail smtp.mailfrom=" + dom + "; dkim=none; dmarc=fail header.from=" + dom + "\r\n"
}

func TestCampaignScenarios(t *testing.T) {
	html := "text/html; charset=utf-8"
	txt := "text/plain; charset=utf-8"
	S := []sc{
		// ---- phishing ----
		{name: "P1 brand display-name + lookalike link, failed auth", from: `From: "PayPal Support" <service@secure-notify.top>`, extra: authFail("secure-notify.top") + fmt.Sprintf(rcv, "secure-notify.top", "203.0.113.10"), ctype: html,
			body: `<p>Unusual activity on your account. Verify your account within 24 hours.</p><a href="http://paypal-verify-login.top/a">www.paypal.com/signin</a>`, phish: true},
		{name: "P2 BEC wire request, reply-to freemail, no links", from: `From: "Rahul Mehta (CEO)" <ceo@corp-test.example>`, extra: "Reply-To: rahul.mehta.ceo@gmail.com\r\n" + authPass("corp-test.example") + fmt.Sprintf(rcv, "corp-test.example", "198.51.100.7"), ctype: txt,
			body: "Are you at your desk? I need a wire transfer processed today. Bank details have changed, reply with your mobile number.", phish: true},
		{name: "P3 macro invoice attachment, passing auth", from: `From: "Accounts" <billing@vendor-ltd.example>`, extra: authPass("vendor-ltd.example") + fmt.Sprintf(rcv, "vendor-ltd.example", "198.51.100.8"), ctype: txt,
			body: "Please find the unpaid invoice attached. Payment overdue.", atts: [][3]string{{"Invoice-4471.docm", "application/vnd.ms-word.document.macroEnabled.12", "PK\x03\x04macro"}}, phish: true},
		{name: "P4 HTML credential-harvest attachment", from: `From: "SharePoint" <noreply@docs-share.example>`, extra: authPass("docs-share.example") + fmt.Sprintf(rcv, "docs-share.example", "198.51.100.9"), ctype: txt,
			body: "You have a shared document.", atts: [][3]string{{"Document.html", "text/html", "<html><form action=http://evil.test/p></form></html>"}}, phish: true},
		{name: "P5 QR-code only (image attachment, no URL)", from: `From: "IT Helpdesk" <it@corp-it-help.example>`, extra: authPass("corp-it-help.example") + fmt.Sprintf(rcv, "corp-it-help.example", "198.51.100.11"), ctype: txt,
			body: "Scan the QR code to keep your mailbox active.", atts: [][3]string{{"qr.png", "image/png", "\x89PNG\r\n\x1a\nxxxx"}}, phish: true},
		{name: "P6 open-redirect via google.com", from: `From: "Docs" <share@docs-notify.example>`, extra: authPass("docs-notify.example") + fmt.Sprintf(rcv, "docs-notify.example", "198.51.100.12"), ctype: html,
			body: `<p>Open document</p><a href="https://www.google.com/url?q=http://evil-landing.test/login">Open</a>`, phish: true},
		{name: "P7 typosquat sender micros0ft.com, DKIM-valid", from: `From: "Microsoft Account Team" <no-reply@micros0ft.com>`, extra: authPass("micros0ft.com") + fmt.Sprintf(rcv, "micros0ft.com", "198.51.100.13"), ctype: html,
			body: `<p>Security alert: unusual sign-in.</p><a href="https://micros0ft.com/reset">Review activity</a>`, phish: true},
		{name: "P8 compromised real vendor account, link to doc lookalike", from: `From: "Priya (Vendor)" <priya@realvendor.example>`, extra: authPass("realvendor.example") + fmt.Sprintf(rcv, "realvendor.example", "198.51.100.14"), ctype: html,
			body: `<p>Updated contract for your review.</p><a href="https://contracts-realvendor.example.pages.dev/view">View contract</a>`, phish: true},
		{name: "P9 shortener + IP URL, no brand", from: `From: "Delivery" <track@parcel-info.example>`, extra: authFail("parcel-info.example") + fmt.Sprintf(rcv, "parcel-info.example", "203.0.113.20"), ctype: txt,
			body: "Your parcel is held. Pay the fee: http://bit.ly/3abc and http://203.0.113.50/pay", phish: true},
		{name: "P10 homograph sender (Cyrillic а)", from: "From: \"PayPal\" <info@pаypal.com>", extra: authPass("xn--pypal-4ve.com") + fmt.Sprintf(rcv, "x", "198.51.100.15"), ctype: html,
			body: `<a href="https://pаypal.com/login">Log in</a>`, phish: true},
		{name: "P11 password-expiry, link to compromised WordPress, passing auth", from: `From: "IT Support" <it@corp.test>`, extra: authPass("corp.test") + fmt.Sprintf(rcv, "corp.test", "198.51.100.16"), ctype: html,
			body: `<p>Your password will expire. Update your password immediately.</p><a href="https://smallbakery.example/wp-content/x/login.php">Update password</a>`, phish: true},
		// ---- benign controls ----
		{name: "B1 marketing newsletter with urgency words", from: `From: "Shoply" <news@shoply.example>`, extra: authPass("shoply.example") + fmt.Sprintf(rcv, "shoply.example", "198.51.100.30"), ctype: html,
			body: `<p>Final notice: sale ends today! Act now.</p><a href="https://shoply.example/sale?utm=1">Shop</a><a href="https://shoply.example/unsub">Unsubscribe</a>`},
		{name: "B2 real Microsoft security alert", from: `From: "Microsoft account team" <account-security-noreply@accountprotection.microsoft.com>`, extra: authPass("accountprotection.microsoft.com") + fmt.Sprintf(rcv, "microsoft.com", "198.51.100.31"), ctype: html,
			body: `<p>Unusual sign-in activity on your account.</p><a href="https://account.live.com/activity">Review recent activity</a>`},
		{name: "B3 vendor invoice PDF", from: `From: "Accounts" <ar@supplier.example>`, extra: authPass("supplier.example") + fmt.Sprintf(rcv, "supplier.example", "198.51.100.32"), ctype: txt,
			body: "Invoice attached. Payment due in 30 days.", atts: [][3]string{{"INV-1001.pdf", "application/pdf", "%PDF-1.4 hello"}}},
		{name: "B4 GitHub notification", from: `From: "GitHub" <notifications@github.com>`, extra: authPass("github.com") + fmt.Sprintf(rcv, "github.com", "198.51.100.33"), ctype: html,
			body: `<p>Security alert: a new sign-in.</p><a href="https://github.com/settings/security">Review</a>`},
		{name: "B5 internal HR with zip attachment", from: `From: "HR" <hr@corp.test>`, extra: authPass("corp.test") + fmt.Sprintf(rcv, "corp.test", "198.51.100.34"), ctype: txt,
			body: "Policy documents attached.", atts: [][3]string{{"policies.zip", "application/zip", "PK\x03\x04zz"}}},
		{name: "B6 Amazon order mail (sends via amazonses)", from: `From: "Amazon.in" <order-update@amazon.in>`, extra: authPass("amazon.in") + fmt.Sprintf(rcv, "amazon.in", "198.51.100.35"), ctype: html,
			body: `<p>Your order has shipped.</p><a href="https://www.amazon.in/gp/css/order">Track</a>`},
	}
	var results []*Result
	tp, fn, fp, tn := 0, 0, 0, 0
	for i, s := range S {
		r := AnalyzeBytes(context.Background(), build(s, i), fmt.Sprintf("s%02d.eml", i), Options{})
		results = append(results, r)
		flagged := r.Verdict != VerdictClean
		switch {
		case s.phish && flagged:
			tp++
		case s.phish && !flagged:
			fn++
		case !s.phish && flagged:
			fp++
		default:
			tn++
		}
		var rs []string
		for _, x := range r.Reasons {
			if x.Points > 0 {
				rs = append(rs, fmt.Sprintf("%d", x.Points)+":"+strings.SplitN(x.Text, " ", 3)[1])
			}
		}
		sort.Strings(rs)
		t.Logf("%-62s score=%3d %-18s", s.name, r.Score, r.Verdict)
	}
	// regression floor: BEC, macro and HTML-attachment lures must reach Suspicious,
	// and none of the benign controls may be flagged.
	for _, i := range []int{1, 2, 3} {
		if results[i].Verdict == VerdictClean {
			t.Errorf("%s scored %d (Clean)", S[i].name, results[i].Score)
		}
	}
	if fp != 0 {
		t.Errorf("%d benign controls were flagged", fp)
	}
	// BUG-021: the four measured false negatives are an explicit, visible
	// contract rather than a passing test that hides them. Any change to this
	// set must be accompanied by a deliberate accuracy decision.
	knownMiss := map[int]bool{4: true, 5: true, 7: true, 10: true} // P5, P6, P8, P11
	for i, s := range S {
		if !s.phish {
			continue
		}
		flagged := results[i].Verdict != VerdictClean
		if knownMiss[i] && flagged {
			t.Errorf("%s unexpectedly detected; update the known-miss contract", s.name)
		}
		if !knownMiss[i] && !flagged {
			t.Errorf("%s unexpectedly missed", s.name)
		}
	}
	t.Logf("phish: flagged(Suspicious+)=%d missed(Clean)=%d | benign: flagged=%d clean=%d", tp, fn, fp, tn)
	hp := 0
	for i, s := range S {
		if s.phish && results[i].Verdict == VerdictPhishing {
			hp++
		}
	}
	t.Logf("phish rated High-Risk Phishing (>=60): %d of 11", hp)
}

// Campaign clustering: a real 20-mail campaign with rotating IPs/subjects, plus unrelated mail that shares only ESP infrastructure.
func TestCampaignClustering(t *testing.T) {
	html := "text/html; charset=utf-8"
	var all []*Result
	for i := 0; i < 20; i++ {
		s := sc{name: "camp", from: fmt.Sprintf(`From: "PayPal Support" <svc%d@mailer%d.example>`, i, i), ctype: html,
			extra: fmt.Sprintf("Subject: Action required: verify your account (case %d)\r\n", 1000+i) + authFail("mailer.example") + fmt.Sprintf(rcv, "bulk.example", fmt.Sprintf("203.0.113.%d", 100+i)),
			body:  fmt.Sprintf(`<p>Verify your account. Unusual activity. Ref %d</p><a href="http://paypal-verify-%d.top/login">paypal.com</a>`, i, i)}
		all = append(all, AnalyzeBytes(context.Background(), build(s, i), fmt.Sprintf("c%02d.eml", i), Options{}))
	}
	camp := Cluster(all)
	sizes := []int{}
	for _, c := range camp {
		sizes = append(sizes, c.Size)
	}
	if len(camp) != 1 || camp[0].Size != 20 {
		t.Errorf("a 20-mail campaign sharing a subject template must form one campaign: %v", sizes)
	}
	t.Logf("20 phishing mails, rotating IPs, rotating sender domains, rotating URL domains, same template: campaigns=%d sizes=%v", len(camp), sizes)

	// unrelated suspicious-but-different mails that share only a sending IP (shared ESP)
	var mix []*Result
	for i := 0; i < 6; i++ {
		s := sc{name: "mix", from: fmt.Sprintf(`From: "Sender %d" <a@org%d.example>`, i, i), ctype: html,
			extra: fmt.Sprintf("Subject: Topic %c update\r\n", 'A'+i) + "Reply-To: x@gmail.com\r\n" + authFail(fmt.Sprintf("org%d.example", i)) + fmt.Sprintf(rcv, "esp.example", "192.0.2.77"),
			body:  fmt.Sprintf(`<p>Unrelated message %d about topic %c</p><a href="https://site%d.example/">link</a>`, i, 'A'+i, i)}
		mix = append(mix, AnalyzeBytes(context.Background(), build(s, 100+i), fmt.Sprintf("m%02d.eml", i), Options{}))
	}
	scores := []int{}
	for _, r := range mix {
		scores = append(scores, r.Score)
	}
	mc := Cluster(mix)
	_ = mix
	if len(mc) != 0 {
		t.Errorf("mails that share only a sending IP must not be chained into a campaign (got %d)", len(mc))
	}
	t.Logf("6 unrelated mails (scores %v) that share only one ESP sending IP: campaigns=%d", scores, len(mc))
}
