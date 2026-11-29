package email

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"osintmap/internal/defang"
	"osintmap/internal/domain"
)

// ---- Authentication-Results ------------------------------------------------

// ParseAuthResults reads the topmost Authentication-Results header (the one
// added by the receiving server; lower ones may have been forged by the
// sender) and returns spf, dkim and dmarc results in lower case.
func ParseAuthResults(headers []string, receivedSPF []string) Auth {
	a := Auth{SPF: "unknown", DKIM: "unknown", DMARC: "unknown"}
	if len(headers) > 0 {
		h := stripComments(headers[0])
		parts := strings.Split(h, ";")
		// BUG-014: an empty Authentication-Results value used to panic on
		// Fields(...)[0] for direct API callers (the batch path only survived
		// because it recovers panics).
		if fields := strings.Fields(parts[0]); len(fields) > 0 {
			a.ARServer = strings.TrimSpace(fields[0])
		}
		seen := map[string]bool{}
		for _, part := range parts[1:] {
			f := strings.Fields(part)
			if len(f) == 0 {
				continue
			}
			kv := strings.SplitN(f[0], "=", 2)
			if len(kv) != 2 {
				continue
			}
			method, res := strings.ToLower(kv[0]), strings.ToLower(kv[1])
			if seen[method] { // keep the first result of each method, but let "pass" of a later DKIM not hide a fail
				if method == "dkim" && a.DKIM == "pass" && res != "pass" {
					a.DKIM = res
				}
				continue
			}
			seen[method] = true
			switch method {
			case "spf":
				a.SPF = res
			case "dkim":
				a.DKIM = res
			case "dmarc":
				a.DMARC = res
			}
		}
	}
	if a.SPF == "unknown" && len(receivedSPF) > 0 {
		if f := strings.Fields(receivedSPF[0]); len(f) > 0 {
			a.SPF = strings.ToLower(f[0])
		}
	}
	return a
}

func stripComments(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return strings.ReplaceAll(strings.ReplaceAll(b.String(), "\r\n", " "), "\n", " ")
}

// ---- DKIM verification (RFC 6376, RFC 8463) --------------------------------

// KeyLookup fetches TXT records, e.g. for "sel._domainkey.example.com".
type KeyLookup func(ctx context.Context, name string) ([]string, error)

type dkimSig struct {
	tags      map[string]string
	raw       string // header line as found (with folding)
	headerIdx int
}

func parseTags(s string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.Join(strings.Fields(kv[1]), "") // tag values: WSP is ignorable (b=, bh=, h= etc.)
		if k == "d" || k == "s" || k == "a" || k == "c" || k == "h" || k == "q" {
			v = strings.TrimSpace(kv[1])
			v = strings.Join(strings.Fields(v), " ")
			if k != "h" {
				v = strings.ReplaceAll(v, " ", "")
			}
		}
		if _, dup := tags[k]; !dup {
			tags[k] = v
		}
	}
	return tags
}

// canonBody implements RFC 6376 section 3.4 and returns the canonical body.
// It is kept for callers and tests that need the bytes; DKIM verification uses
// canonBodyTo, which never materialises the canonical form (BUG-045).
func canonBody(body []byte, relaxed bool) []byte {
	var buf bytes.Buffer
	canonBodyTo(&buf, body, relaxed, -1)
	if buf.Len() == 0 {
		return nil
	}
	return buf.Bytes()
}

// limitWriter forwards at most limit bytes (limit < 0: unlimited) and counts
// what it was offered, so the canonical length is known without storing it.
type limitWriter struct {
	w      io.Writer
	limit  int64
	offer  int64
	passed int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	l.offer += int64(len(p))
	if l.w == nil {
		return len(p), nil
	}
	q := p
	if l.limit >= 0 && l.passed+int64(len(q)) > l.limit {
		q = q[:l.limit-l.passed]
	}
	if len(q) > 0 {
		n, err := l.w.Write(q)
		l.passed += int64(n)
		if err != nil {
			return n, err
		}
	}
	return len(p), nil
}

// canonBodyTo streams the canonical body into w (nil = count only) in O(longest
// line) extra memory and returns the full canonical length. At most limit bytes
// reach w (limit < 0 = all). Semantics match the old slice-based code: CRLF
// normalisation, relaxed whitespace folding, trailing empty lines removed, an
// empty simple body is a single CRLF and an empty relaxed body is empty.
func canonBodyTo(w io.Writer, body []byte, relaxed bool, limit int64) int64 {
	lw := &limitWriter{w: w, limit: limit}
	crlf := []byte("\r\n")
	pending := 0 // empty lines seen but not yet emitted
	wrote := false
	for len(body) > 0 {
		var line []byte
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, body = body[:i], body[i+1:]
			line = bytes.TrimSuffix(line, []byte("\r")) // CRLF (or bare LF) line end
		} else {
			// Unterminated last line: a trailing bare CR is data (RFC 6376 only
			// defines CRLF as a line end), so it is not stripped.
			line, body = body, nil
		}
		if relaxed {
			line = bytes.TrimRight(line, " \t")
		}
		if len(line) == 0 {
			pending++
			continue
		}
		for ; pending > 0; pending-- {
			lw.Write(crlf)
		}
		if !relaxed {
			lw.Write(line)
		} else {
			for len(line) > 0 {
				j := bytes.IndexAny(line, " \t")
				if j < 0 {
					lw.Write(line)
					break
				}
				lw.Write(line[:j])
				k := j
				for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
					k++
				}
				lw.Write([]byte{' '})
				line = line[k:]
			}
		}
		lw.Write(crlf)
		wrote = true
	}
	if !wrote && !relaxed {
		lw.Write(crlf)
	}
	return lw.offer
}

func canonHeader(line string, relaxed bool) string {
	if !relaxed {
		return line + "\r\n"
	}
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return line + "\r\n"
	}
	name := strings.ToLower(strings.TrimRight(line[:i], " \t"))
	val := strings.ReplaceAll(strings.ReplaceAll(line[i+1:], "\r\n", ""), "\n", "")
	val = strings.Join(strings.FieldsFunc(val, func(r rune) bool { return r == ' ' || r == '\t' }), " ")
	return name + ":" + val + "\r\n"
}

// removeB blanks the value of the b= tag in a DKIM-Signature header line.
func removeB(line string) string {
	i := strings.IndexByte(line, ':')
	head, val := line[:i+1], line[i+1:]
	var out strings.Builder
	out.WriteString(head)
	for n, part := range strings.Split(val, ";") {
		if n > 0 {
			out.WriteByte(';')
		}
		t := strings.TrimLeft(part, " \t\r\n")
		if strings.HasPrefix(t, "b=") && !strings.HasPrefix(t, "bh=") {
			lead := part[:len(part)-len(t)]
			out.WriteString(lead + "b=")
			continue
		}
		out.WriteString(part)
	}
	return out.String()
}

// VerifyDKIM checks every DKIM-Signature of the message cryptographically.
// fromDomain is used only to report alignment.
func VerifyDKIM(ctx context.Context, p *parsed, fromDomain string, lookup KeyLookup, now time.Time) []DKIMResult {
	var out []DKIMResult
	for i, h := range p.RawHeaders {
		if !strings.EqualFold(h.Name, "DKIM-Signature") {
			continue
		}
		r := verifyOne(ctx, p, dkimSig{tags: parseTags(h.Line[strings.IndexByte(h.Line, ':')+1:]), raw: h.Line, headerIdx: i}, lookup, now)
		r.AlignedWithFrom = aligned(r.Domain, fromDomain)
		r.Domain = defang.Domain(r.Domain)
		out = append(out, r)
		if len(out) >= 5 { // a message with dozens of signatures is a DoS attempt
			break
		}
	}
	return out
}

func aligned(d, from string) bool {
	d, from = strings.ToLower(d), strings.ToLower(from)
	if d == "" || from == "" {
		return false
	}
	if d == from {
		return true
	}
	_, s1, t1 := domain.SplitSLD(d)
	_, s2, t2 := domain.SplitSLD(from)
	return s1 == s2 && t1 == t2 && s1 != ""
}

func verifyOne(ctx context.Context, p *parsed, s dkimSig, lookup KeyLookup, now time.Time) DKIMResult {
	t := s.tags
	res := DKIMResult{Domain: strings.ToLower(t["d"]), Selector: t["s"], Algorithm: strings.ToLower(t["a"])}
	fail := func(result, why string) DKIMResult { res.Result, res.Reason = result, why; return res }

	if t["v"] != "1" || res.Domain == "" || res.Selector == "" || t["b"] == "" || t["bh"] == "" || t["h"] == "" {
		return fail("permerror", "malformed DKIM-Signature (missing required tag)")
	}
	if !strings.Contains(res.Domain, ".") || strings.ContainsAny(res.Domain+res.Selector, " /\\\"'") {
		return fail("permerror", "invalid d= or s=")
	}
	var hashFn func() hashImpl
	switch res.Algorithm {
	case "rsa-sha256", "ed25519-sha256":
		hashFn = func() hashImpl { return hashImpl{h: sha256.New(), id: crypto.SHA256} }
	case "rsa-sha1":
		hashFn = func() hashImpl { return hashImpl{h: sha1.New(), id: crypto.SHA1} }
	default:
		return fail("permerror", "unsupported algorithm "+t["a"])
	}
	// BUG-010: RFC 6376 treats an expired signature as PERMFAIL, not as a
	// cryptographic verification failure. Reporting it as "fail" made old
	// mail look tampered with and added the full 12-point authentication
	// penalty purely because the message was analysed after x=.
	if x, err := strconv.ParseInt(t["x"], 10, 64); err == nil && x > 0 && now.Unix() > x {
		return fail("permerror", "signature expired")
	}
	hc, bc := "simple", "simple"
	if c := strings.ToLower(t["c"]); c != "" {
		parts := strings.SplitN(c, "/", 2)
		hc = parts[0]
		if len(parts) == 2 {
			bc = parts[1]
		}
	}
	if (hc != "simple" && hc != "relaxed") || (bc != "simple" && bc != "relaxed") {
		return fail("permerror", "unsupported canonicalization")
	}

	// 1. body hash
	body := p.Raw[p.BodyStart:]
	canonLen := canonBodyTo(nil, body, bc == "relaxed", -1)
	limit := int64(-1)
	if l, err := strconv.Atoi(t["l"]); err == nil && t["l"] != "" {
		if l < 0 || int64(l) > canonLen {
			return fail("fail", "body length tag exceeds body")
		}
		limit = int64(l)
	}
	bh := hashFn()
	canonBodyTo(bh.h, body, bc == "relaxed", limit)
	wantBH, err := base64.StdEncoding.DecodeString(t["bh"])
	if err != nil || !bytes.Equal(bh.h.Sum(nil), wantBH) {
		return fail("fail", "body hash did not verify (message body was modified)")
	}

	// 2. public key
	keyRecs, err := lookup(ctx, res.Selector+"._domainkey."+res.Domain)
	if err != nil {
		return fail("temperror", "DKIM key lookup failed: "+err.Error())
	}
	var keyTags map[string]string
	for _, rec := range keyRecs {
		if tg := parseTags(rec); tg["p"] != "" || strings.Contains(rec, "p=") {
			keyTags = tg
			break
		}
	}
	if keyTags == nil {
		return fail("permerror", "no DKIM key published at "+res.Selector+"._domainkey")
	}
	if keyTags["p"] == "" {
		return fail("fail", "DKIM key was revoked (empty p=)")
	}
	der, err := base64.StdEncoding.DecodeString(keyTags["p"])
	if err != nil {
		return fail("permerror", "DKIM key is not valid base64")
	}

	// 3. header hash
	signed := strings.Fields(strings.ReplaceAll(strings.ToLower(t["h"]), ":", " "))
	used := map[string]int{}
	hh := hashFn()
	for _, name := range signed {
		// the n-th occurrence of a name is taken from the bottom up
		var matches []rawHeader
		for _, h := range p.RawHeaders {
			if strings.EqualFold(h.Name, name) {
				matches = append(matches, h)
			}
		}
		idx := len(matches) - 1 - used[name]
		used[name]++
		if idx < 0 {
			continue // signing a non-existent header is allowed (prevents adding it)
		}
		hh.h.Write([]byte(canonHeader(matches[idx].Line, hc == "relaxed")))
	}
	sigLine := removeB(s.raw)
	hh.h.Write([]byte(strings.TrimSuffix(canonHeader(sigLine, hc == "relaxed"), "\r\n")))
	digest := hh.h.Sum(nil)

	sig, err := base64.StdEncoding.DecodeString(t["b"])
	if err != nil {
		return fail("permerror", "signature is not valid base64")
	}
	switch res.Algorithm {
	case "ed25519-sha256":
		if len(der) != ed25519.PublicKeySize {
			return fail("permerror", "bad ed25519 key length")
		}
		if !ed25519.Verify(ed25519.PublicKey(der), digest, sig) {
			return fail("fail", "signature did not verify (headers were modified or wrong key)")
		}
	default:
		var pub *rsa.PublicKey
		if k, err := x509.ParsePKIXPublicKey(der); err == nil {
			pub, _ = k.(*rsa.PublicKey)
		} else if k, err := x509.ParsePKCS1PublicKey(der); err == nil {
			pub = k
		}
		if pub == nil {
			return fail("permerror", "unusable RSA public key")
		}
		if pub.N.BitLen() < 1024 {
			return fail("fail", fmt.Sprintf("RSA key too weak (%d bits)", pub.N.BitLen()))
		}
		if err := rsa.VerifyPKCS1v15(pub, hh.id, digest, sig); err != nil {
			return fail("fail", "signature did not verify (headers were modified or wrong key)")
		}
		if res.Algorithm == "rsa-sha1" {
			res.Reason = "valid but SHA-1 is deprecated"
		}
	}
	res.Result = "pass"
	return res
}

type hashImpl struct {
	h interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
	id crypto.Hash
}
