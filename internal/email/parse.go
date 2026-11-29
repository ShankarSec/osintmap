package email

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"unicode/utf8"
)

// limits keep hostile MIME structures (nesting bombs, thousands of parts)
// from burning CPU or memory.
const (
	maxDepth     = 12
	maxParts     = 400
	maxTextBytes = 2 << 20
	sniffBytes   = 512
)

type rawAtt struct {
	Name, CType string
	Size        int64
	SHA256      string
	Skipped     string
	Head        []byte
	Disposition string
}

type rawLink struct {
	URL   string
	Where string // header | text | html-href | html-text | form
	Text  string // anchor text for html-href
}

// parsed is the internal, raw (un-defanged) view of a message. It never
// leaves this package: analyze() converts it to a defanged Result.
type parsed struct {
	Header     mail.Header
	RawHeaders []rawHeader // original order, for DKIM
	BodyStart  int         // offset of the body inside raw
	Raw        []byte

	Subject            string
	FromName, FromAddr string
	ReturnPath         string
	ReplyToAddr        string
	Received           []string
	SendingIP          string
	Text               string
	HTML               string
	Links              []rawLink
	Atts               []rawAtt
	Notes              []string
	MessageID          string
}

type rawHeader struct{ Name, Line string } // Line includes folding, no trailing CRLF

var (
	wordDec = &mime.WordDecoder{CharsetReader: func(cs string, in io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(io.LimitReader(in, 1<<20))
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(cs, "utf-8") || strings.EqualFold(cs, "us-ascii") {
			return bytes.NewReader(b), nil
		}
		return strings.NewReader(latin1(b)), nil // best effort for other charsets
	}}
	ipRe        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b`)
	hrefRe      = regexp.MustCompile(`(?is)<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a\s*>`)
	srcRe       = regexp.MustCompile(`(?is)<(?:img|iframe|script|link|embed)\b[^>]*?\b(?:src|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	formRe      = regexp.MustCompile(`(?is)<form\b[^>]*?\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	tagRe       = regexp.MustCompile(`(?s)<[^>]*>`)
	styleRe     = regexp.MustCompile(`(?is)<(?:style|script)\b.*?</(?:style|script)>`)
	urlInTxt    = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s<>"'()\[\]{}\\^|` + "`" + `]+`)
	mailtoInTxt = regexp.MustCompile(`(?i)\bmailto:[^\s<>"\']+`)
	wwwInTxt    = regexp.MustCompile(`(?i)\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^\s<>"']*)?`)
)

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func decodeHeader(s string) string {
	d, err := wordDec.DecodeHeader(s)
	if err != nil {
		return s
	}
	return d
}

// splitHeaders returns the header lines in original order and the offset of
// the first body byte. It accepts both CRLF and bare LF.
func splitHeaders(raw []byte) ([]rawHeader, int) {
	var hs []rawHeader
	pos := 0
	var cur *rawHeader
	for pos < len(raw) {
		end := bytes.IndexByte(raw[pos:], '\n')
		var line []byte
		next := len(raw)
		if end < 0 {
			line = raw[pos:]
		} else {
			line = raw[pos : pos+end]
			next = pos + end + 1
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 { // blank line: end of headers
			return hs, next
		}
		if (line[0] == ' ' || line[0] == '\t') && cur != nil {
			cur.Line += "\r\n" + string(line)
			hs[len(hs)-1] = *cur
		} else if i := bytes.IndexByte(line, ':'); i > 0 {
			h := rawHeader{Name: string(line[:i]), Line: string(line)}
			hs = append(hs, h)
			cur = &hs[len(hs)-1]
		}
		pos = next
	}
	return hs, len(raw)
}

// parseMessage parses raw .eml bytes. maxAtt is the per-attachment cap in bytes.
func parseMessage(raw []byte, maxAtt int64) (*parsed, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("not a parseable RFC 5322 message: %w", err)
	}
	p := &parsed{Header: msg.Header, Raw: raw}
	p.RawHeaders, p.BodyStart = splitHeaders(raw)

	p.Subject = decodeHeader(msg.Header.Get("Subject"))
	p.MessageID = strings.TrimSpace(msg.Header.Get("Message-Id"))
	p.FromName, p.FromAddr = parseAddr(msg.Header.Get("From"))
	if rp := strings.TrimSpace(msg.Header.Get("Return-Path")); rp != "" {
		_, p.ReturnPath = parseAddr(rp)
		if rp == "<>" {
			p.ReturnPath = ""
		}
	}
	_, p.ReplyToAddr = parseAddr(msg.Header.Get("Reply-To"))
	p.Received = msg.Header["Received"]
	p.SendingIP = originIP(p.Received, msg.Header.Get("X-Originating-Ip"))

	// header URLs (List-Unsubscribe etc.)
	for _, k := range []string{"List-Unsubscribe", "List-Post", "X-Report-Abuse", "List-Archive", "List-Help"} {
		for _, v := range msg.Header[k] {
			for _, u := range urlInTxt.FindAllString(v, -1) {
				p.Links = append(p.Links, rawLink{URL: u, Where: "header"})
			}
		}
	}

	ct := msg.Header.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	budget := maxParts
	err = walkPart(p, textproto.MIMEHeader(msg.Header), msg.Body, 0, &budget, maxAtt)
	if err != nil {
		p.Notes = append(p.Notes, "MIME parsing stopped early: "+err.Error())
	}
	extractLinks(p)
	return p, nil
}

func parseAddr(s string) (name, addr string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if a, err := mail.ParseAddress(s); err == nil {
		return decodeHeader(a.Name), strings.ToLower(a.Address)
	}
	// malformed header: salvage <addr> or a bare address
	if i, j := strings.IndexByte(s, '<'), strings.LastIndexByte(s, '>'); i >= 0 && j > i {
		return decodeHeader(strings.Trim(strings.TrimSpace(s[:i]), `"`)), strings.ToLower(strings.TrimSpace(s[i+1 : j]))
	}
	if strings.Count(s, "@") == 1 && !strings.ContainsAny(s, " ,;") {
		return "", strings.ToLower(s)
	}
	return decodeHeader(s), ""
}

// originIP picks the oldest public IP in the Received chain (the hop closest
// to the sender). The earliest hops are attacker-controlled, so this is an
// indicator, not proof.
func originIP(received []string, xorig string) string {
	for i := len(received) - 1; i >= 0; i-- {
		for _, m := range ipRe.FindAllString(received[i], -1) {
			if ip := net.ParseIP(m); ip != nil && publicIP(ip) {
				return ip.String()
			}
		}
	}
	xorig = strings.Trim(strings.TrimSpace(xorig), "[]")
	if ip := net.ParseIP(xorig); ip != nil && publicIP(ip) {
		return ip.String()
	}
	return ""
}

func publicIP(ip net.IP) bool {
	return !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast())
}

func walkPart(p *parsed, h textproto.MIMEHeader, body io.Reader, depth int, budget *int, maxAtt int64) error {
	if *budget--; *budget < 0 {
		return errors.New("too many MIME parts")
	}
	if depth > maxDepth {
		return errors.New("MIME nesting too deep")
	}
	ctype, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || ctype == "" {
		ctype, params = "text/plain", map[string]string{}
	}
	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := dparams["filename"]
	if name == "" {
		name = params["name"]
	}
	name = decodeHeader(name)

	// A forwarded message is a complete RFC 5322 message. Parsing it as an
	// opaque attachment would hide its links and bodies from the analyst, so
	// walk it recursively under the same depth/part budget. Raw bytes are
	// never written anywhere.
	if ctype == "message/rfc822" {
		inner, ierr := mail.ReadMessage(body)
		if ierr == nil {
			p.Notes = append(p.Notes, "nested message/rfc822 part parsed for links and text")
			if werr := walkPart(p, textproto.MIMEHeader(inner.Header), inner.Body, depth+1, budget, maxAtt); werr != nil {
				p.Notes = append(p.Notes, "nested message parse stopped early: "+werr.Error())
			}
			return nil
		}
		p.Notes = append(p.Notes, "nested message/rfc822 part could not be parsed: "+ierr.Error())
	}

	if strings.HasPrefix(ctype, "multipart/") {
		b := params["boundary"]
		if b == "" {
			return errors.New("multipart without boundary")
		}
		mr := multipart.NewReader(body, b)
		for {
			part, err := mr.NextRawPart() // raw: we decode transfer encodings ourselves
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if err := walkPart(p, part.Header, part, depth+1, budget, maxAtt); err != nil {
				return err
			}
		}
	}

	dec := decoder(h.Get("Content-Transfer-Encoding"), body)
	isAttachment := strings.EqualFold(disp, "attachment") || name != "" ||
		(!strings.HasPrefix(ctype, "text/") && ctype != "message/delivery-status")
	if !isAttachment {
		b, rerr := io.ReadAll(io.LimitReader(dec, maxTextBytes))
		if rerr != nil {
			p.Notes = append(p.Notes, "body part decode error: "+rerr.Error())
		}
		if cs := strings.ToLower(strings.TrimSpace(params["charset"])); cs != "" && cs != "utf-8" && cs != "utf8" && cs != "us-ascii" && !utf8.Valid(b) {
			p.Notes = append(p.Notes, "body part charset "+cs+" decoded as Latin-1 (best effort)")
		}
		txt := toUTF8(b, params["charset"])
		if ctype == "text/html" {
			if p.HTML != "" {
				p.HTML += "\n"
			}
			p.HTML += txt
		} else {
			if p.Text != "" {
				p.Text += "\n"
			}
			p.Text += txt
		}
		return nil
	}
	p.Atts = append(p.Atts, hashAttachment(name, ctype, disp, dec, maxAtt))
	return nil
}

// hashAttachment streams the decoded bytes through SHA-256. Nothing is
// written anywhere and at most maxAtt+1 bytes are read.
func hashAttachment(name, ctype, disp string, r io.Reader, maxAtt int64) rawAtt {
	a := rawAtt{Name: name, CType: ctype, Disposition: disp}
	h := sha256.New()
	hw := &headCap{h: h}
	n, err := io.Copy(hw, io.LimitReader(r, maxAtt+1))
	a.Head = hw.head
	a.Size = n
	switch {
	case n > maxAtt:
		a.Skipped = fmt.Sprintf("exceeds the %d MB attachment cap: not hashed", maxAtt>>20)
		a.SHA256 = ""
	case err != nil:
		a.Skipped = "decode error: " + err.Error()
	default:
		a.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	return a
}

type headCap struct {
	h    hash.Hash
	head []byte
}

func (w *headCap) Write(b []byte) (int, error) {
	if len(w.head) < sniffBytes {
		n := sniffBytes - len(w.head)
		if n > len(b) {
			n = len(b)
		}
		w.head = append(w.head, b[:n]...)
	}
	return w.h.Write(b)
}

func decoder(cte string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &b64Filter{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// b64Filter drops whitespace and anything outside the base64 alphabet so that
// sloppy encoders do not abort the decode.
type b64Filter struct{ r io.Reader }

func (f *b64Filter) Read(p []byte) (int, error) {
	for {
		n, err := f.r.Read(p)
		j := 0
		for _, c := range p[:n] {
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' {
				p[j] = c
				j++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

func toUTF8(b []byte, charset string) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return latin1(b)
}

// extractLinks fills p.Links from the text and HTML bodies.
func extractLinks(p *parsed) {
	seen := map[string]bool{}
	add := func(l rawLink) {
		l.URL = strings.TrimSpace(html.UnescapeString(l.URL))
		l.URL = strings.TrimRight(l.URL, ".,;:!?'\"")
		if l.URL == "" {
			return
		}
		// Only collect actionable web/mail links; reject executable and data schemes.
		low := strings.ToLower(l.URL)
		if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") && !strings.HasPrefix(low, "mailto:") && !strings.HasPrefix(low, "//") {
			return
		}
		k := l.Where + "|" + l.URL + "|" + l.Text
		if !seen[k] {
			seen[k] = true
			p.Links = append(p.Links, l)
		}
	}
	for _, u := range urlInTxt.FindAllString(p.Text, -1) {
		add(rawLink{URL: u, Where: "text"})
	}
	for _, u := range mailtoInTxt.FindAllString(p.Text, -1) {
		add(rawLink{URL: u, Where: "text"})
	}
	for _, u := range wwwInTxt.FindAllString(p.Text, -1) {
		add(rawLink{URL: "http://" + u, Where: "text"})
	}
	if p.HTML == "" {
		return
	}
	body := styleRe.ReplaceAllString(p.HTML, "")
	for _, m := range hrefRe.FindAllStringSubmatch(p.HTML, -1) {
		href := first(m[1], m[2], m[3])
		inner := html.UnescapeString(strings.TrimSpace(tagRe.ReplaceAllString(m[4], " ")))
		add(rawLink{URL: href, Where: "html-href", Text: inner})
	}
	for _, m := range srcRe.FindAllStringSubmatch(p.HTML, -1) {
		add(rawLink{URL: first(m[1], m[2], m[3]), Where: "html-src"})
	}
	for _, m := range formRe.FindAllStringSubmatch(p.HTML, -1) {
		add(rawLink{URL: first(m[1], m[2], m[3]), Where: "form"})
	}
	plain := html.UnescapeString(tagRe.ReplaceAllString(body, " "))
	for _, u := range urlInTxt.FindAllString(plain, -1) {
		add(rawLink{URL: u, Where: "html-text"})
	}
	if p.Text == "" {
		p.Text = strings.Join(strings.Fields(plain), " ") // used for keyword scanning only
	}
}

func first(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
