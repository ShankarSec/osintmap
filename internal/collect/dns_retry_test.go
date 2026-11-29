package collect

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"osintmap/internal/evidence"
)

type flaky struct {
	fails int32
	calls int32
	txt   map[string][]string
}

func (f *flaky) LookupHost(context.Context, string) ([]string, error) { return nil, nil }
func (f *flaky) LookupCNAME(context.Context, string) (string, error)  { return "", nil }
func (f *flaky) LookupMX(context.Context, string) ([]*net.MX, error)  { return nil, nil }
func (f *flaky) LookupNS(context.Context, string) ([]*net.NS, error)  { return nil, nil }
func (f *flaky) LookupTXT(_ context.Context, n string) ([]string, error) {
	if atomic.AddInt32(&f.calls, 1) <= f.fails {
		return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}
	return f.txt[n], nil
}

func newDNS(r, tcp Resolver) *DNS {
	return &DNS{R: r, TCP: tcp, Timeout: time.Second, RetryDelay: time.Millisecond, Log: evidence.NewLog()}
}

func TestTXTRetryRecovers(t *testing.T) {
	f := &flaky{fails: 2, txt: map[string][]string{"t.test": {"v=spf1 -all"}, "_dmarc.t.test": {"v=DMARC1; p=reject"}}}
	ap := newDNS(f, nil).Apex(context.Background(), "t.test")
	if ap.TXTFailed || len(ap.SPF) != 1 {
		t.Fatalf("a transient failure must be retried: %+v", ap)
	}
}

func TestTXTPersistentFailureFlagged(t *testing.T) {
	f := &flaky{fails: 1 << 20}
	ap := newDNS(f, nil).Apex(context.Background(), "t.test")
	if !ap.TXTFailed || !ap.DMARCFailed || ap.LookupErrors < 2 {
		t.Fatalf("%+v", ap)
	}
	if f.calls != 6 { // 3 attempts for the apex TXT + 3 for _dmarc
		t.Fatalf("calls=%d", f.calls)
	}
}

func TestLastAttemptUsesTCPResolver(t *testing.T) {
	udp := &flaky{fails: 1 << 20}
	tcp := &flaky{txt: map[string][]string{"t.test": {"v=spf1 -all"}}}
	ap := newDNS(udp, tcp).Apex(context.Background(), "t.test")
	if ap.TXTFailed || len(ap.SPF) != 1 || tcp.calls == 0 {
		t.Fatalf("tcp fallback not used: %+v tcpCalls=%d", ap, tcp.calls)
	}
}

func TestNotFoundIsNeverRetried(t *testing.T) {
	r := &nfRes{}
	ap := newDNS(r, nil).Apex(context.Background(), "t.test")
	if r.calls != 2 || ap.TXTFailed || ap.LookupErrors != 0 {
		t.Fatalf("calls=%d %+v", r.calls, ap)
	}
}

type nfRes struct{ calls int32 }

func (r *nfRes) LookupHost(context.Context, string) ([]string, error) { return nil, nil }
func (r *nfRes) LookupCNAME(context.Context, string) (string, error)  { return "", nil }
func (r *nfRes) LookupMX(context.Context, string) ([]*net.MX, error)  { return nil, nil }
func (r *nfRes) LookupNS(context.Context, string) ([]*net.NS, error)  { return nil, nil }
func (r *nfRes) LookupTXT(_ context.Context, n string) ([]string, error) {
	atomic.AddInt32(&r.calls, 1)
	return nil, &net.DNSError{IsNotFound: true, Name: n}
}

func TestDuplicateSPFNotCollapsed(t *testing.T) {
	f := &flaky{txt: map[string][]string{"t.test": {"v=spf1 -all", "v=spf1 -all"}}}
	ap := newDNS(f, nil).Apex(context.Background(), "t.test")
	if len(ap.SPF) != 2 {
		t.Fatalf("identical duplicate SPF records must stay visible: %v", ap.SPF)
	}
}

func TestIsRecord(t *testing.T) {
	for in, want := range map[string]bool{"v=spf1": true, "V=SPF1 -all": true, " v=spf1 a": true, "v=spf10 a": false, "v=spf1x": false, "v=DMARC1;p=none": true} {
		tag := "v=spf1"
		if in == "v=DMARC1;p=none" {
			tag = "v=dmarc1"
		}
		if got := isRecord(in, tag); got != want {
			t.Errorf("isRecord(%q)=%v want %v", in, got, want)
		}
	}
}
