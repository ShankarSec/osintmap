package analyze_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"osintmap/internal/analyze"
	"osintmap/internal/collect"
	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

func enc(n string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}
func rr(typ uint16, rdata []byte) []byte {
	b := []byte{0xC0, 0x0C, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0}
	binary.BigEndian.PutUint16(b[2:], typ)
	binary.BigEndian.PutUint16(b[10:], uint16(len(rdata)))
	return append(b, rdata...)
}
func txt(s string) []byte {
	var out []byte
	for len(s) > 0 {
		n := len(s)
		if n > 255 {
			n = 255
		}
		out = append(out, byte(n))
		out = append(out, s[:n]...)
		s = s[n:]
	}
	return out
}

type zone map[string][]byte // "name/type" -> concatenated RRs ; missing => NXDOMAIN

type srv struct {
	z      zone
	known  map[string]bool // names that exist (for NODATA vs NXDOMAIN)
	udpBig int             // truncate UDP answers larger than this
}

func (s *srv) reply(q []byte, udp bool) []byte {
	i := 12
	var name []string
	for q[i] != 0 {
		l := int(q[i])
		name = append(name, string(q[i+1:i+1+l]))
		i += 1 + l
	}
	i++
	qt := binary.BigEndian.Uint16(q[i:])
	qend := i + 4
	key := strings.Join(name, ".") + fmt.Sprintf("/%d", qt)
	flags := uint16(0x8180)
	var ans []byte
	n := 0
	if a, ok := s.z[key]; ok {
		ans = a
		n = countRR(a)
	} else if !s.known[strings.Join(name, ".")] {
		flags |= 3
	}
	// CNAME chain for A/AAAA queries
	if c, ok := s.z[strings.Join(name, ".")+"/5"]; ok && qt != 5 {
		ans = append(append([]byte{}, c...), ans...)
		n += 1
	}
	h := make([]byte, 12)
	copy(h, q[:2])
	if udp && s.udpBig > 0 && len(ans) > s.udpBig {
		flags |= 0x0200
		ans = nil
		n = 0
	}
	binary.BigEndian.PutUint16(h[2:], flags)
	binary.BigEndian.PutUint16(h[4:], 1)
	binary.BigEndian.PutUint16(h[6:], uint16(n))
	out := append(h, q[12:qend]...)
	return append(out, ans...)
}
func countRR(b []byte) int {
	c := 0
	for len(b) > 0 {
		l := int(binary.BigEndian.Uint16(b[10:]))
		b = b[12+l:]
		c++
	}
	return c
}

func start(t *testing.T, s *srv, tcp bool) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	addr := pc.LocalAddr().String()
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(s.reply(append([]byte{}, buf[:n]...), true), a)
		}
	}()
	if tcp {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Skip(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					for {
						var ln [2]byte
						if _, err := c.Read(ln[:]); err != nil {
							return
						}
						q := make([]byte, binary.BigEndian.Uint16(ln[:]))
						n := 0
						for n < len(q) {
							m, err := c.Read(q[n:])
							if err != nil {
								return
							}
							n += m
						}
						r := s.reply(q, false)
						binary.BigEndian.PutUint16(ln[:], uint16(len(r)))
						c.Write(append(ln[:], r...))
					}
				}()
			}
		}()
		t.Cleanup(func() { l.Close() })
	}
	t.Cleanup(func() { pc.Close() })
	return addr
}

func world() *srv {
	z := zone{}
	ns := enc("ns1.big.test")
	z["big.test/2"] = rr(2, ns)
	mx := append([]byte{0, 10}, enc("mail.big.test")...)
	z["big.test/15"] = rr(15, mx)
	var all []byte
	for i := 0; i < 14; i++ {
		all = append(all, rr(16, txt(fmt.Sprintf("site-verification-%d=%s", i, strings.Repeat("x", 150))))...)
	}
	all = append(all, rr(16, txt("v=spf1 include:_spf-a.big.test include:_spf-b.big.test -all"))...)
	z["big.test/16"] = all
	z["_dmarc.big.test/16"] = rr(16, txt("v=DMARC1; p=reject"))
	z["big.test/1"] = rr(1, []byte{192, 0, 2, 1})
	// Traffic-Manager-like name: exists, CNAME -> profile that exists but returns NODATA for A/AAAA
	z["tm.big.test/5"] = rr(5, enc("prof.trafficmanager.net"))
	return &srv{z: z, known: map[string]bool{"big.test": true, "tm.big.test": true, "_dmarc.big.test": true, "prof.trafficmanager.net": true}, udpBig: 1000}
}

func run(t *testing.T, addr string, withTCP bool) (model.Apex, []model.Finding) {
	r := collect.NewResolver(addr, 3*time.Second)
	d := &collect.DNS{R: r, Timeout: 3 * time.Second, RetryDelay: time.Millisecond, Log: evidence.NewLog()}
	if withTCP {
		d.TCP = collect.NewTCPResolver(addr, 3*time.Second)
	}
	ap := d.Apex(context.Background(), "big.test")
	f := analyze.Findings(&model.Snapshot{Domain: "big.test", Apex: ap, Assets: []model.Asset{{Name: "big.test", Type: "apex", Alive: true}}}, time.Now())
	return ap, f
}

func hasTitle(f []model.Finding, title string) bool {
	for _, x := range f {
		if x.Title == title {
			return true
		}
	}
	return false
}

// Large TXT set, UDP answer truncated, TCP works: SPF must be found.
func TestLargeTXTOverTCP(t *testing.T) {
	ap, f := run(t, start(t, world(), true), false)
	if len(ap.SPF) != 1 || ap.TXTFailed || hasTitle(f, "No SPF record") {
		t.Fatalf("spf=%d txtFailed=%v findings=%v", len(ap.SPF), ap.TXTFailed, f)
	}
}

// txtFailureResolver returns valid NS/MX/DMARC answers but a transient error
// for the apex TXT lookup. Using a stub keeps this regression test independent
// of UDP truncation and TCP fallback behaviour, which differs between runners.
type txtFailureResolver struct{}

func (txtFailureResolver) LookupHost(context.Context, string) ([]string, error) { return nil, nil }
func (txtFailureResolver) LookupCNAME(context.Context, string) (string, error)  { return "", nil }
func (txtFailureResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return []*net.MX{{Pref: 10, Host: "mail.big.test."}}, nil
}
func (txtFailureResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	return []*net.NS{{Host: "ns1.big.test."}}, nil
}
func (txtFailureResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if name == "_dmarc.big.test" {
		return []string{"v=DMARC1; p=reject"}, nil
	}
	return nil, &net.DNSError{Err: "TXT lookup timed out", Name: name, IsTimeout: true}
}

// A failing TXT lookup means "could not be evaluated", never "No SPF record"
// (the original Bug #1 symptom).
func TestTXTFailureIsNotAbsence(t *testing.T) {
	d := &collect.DNS{
		R: txtFailureResolver{}, Timeout: time.Second,
		RetryDelay: time.Millisecond, Log: evidence.NewLog(),
	}
	ap := d.Apex(context.Background(), "big.test")
	f := analyze.Findings(&model.Snapshot{
		Domain: "big.test", Apex: ap,
		Assets: []model.Asset{{Name: "big.test", Type: "apex", Alive: true}},
	}, time.Now())
	if !ap.TXTFailed || ap.LookupErrors == 0 {
		t.Fatalf("expected a flagged failure: %+v", ap)
	}
	if hasTitle(f, "No SPF record") || !hasTitle(f, "SPF could not be evaluated") {
		t.Fatalf("findings=%v", f)
	}
}
