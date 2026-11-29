package ipintel

import (
	"context"
	"strings"
	"testing"
	"time"
)

// BUG-019 regression: the source label must reflect providers that actually
// produced usable data, not just providers whose HTTP call returned.
func TestSourceLabelOnPartialFailures(t *testing.T) {
	g := &fakeGetter{
		byURL: map[string][]byte{
			// RDAP transport succeeded but the body is not JSON.
			rdapBase + "1.1.1.1": []byte(`not json`),
		},
		err: map[string]error{
			ripeStatBase + "1.1.1.1": context.DeadlineExceeded,
		},
	}
	c := Client{HTTP: g, Now: fixedNow}
	o := c.Enrich(context.Background(), "1.1.1.1")
	if o.Source != "local" || o.Network != nil {
		t.Fatalf("overstated source: %+v", o)
	}

	g2 := &fakeGetter{
		byURL: map[string][]byte{
			rdapBase + "1.1.1.1":     []byte(`{"name":"APNIC-AP","startAddress":"1.1.1.0","endAddress":"1.1.1.255"}`),
			ripeStatBase + "1.1.1.1": []byte(`{"status":"ERROR"}`),
		},
	}
	o2 := (Client{HTTP: g2, Now: fixedNow}).Enrich(context.Background(), "1.1.1.1")
	if o2.Source != "rdap" {
		t.Fatalf("RDAP-only source not reported: %+v", o2)
	}
}

type ctxErrGetter struct{}

func (ctxErrGetter) Get(ctx context.Context, _, _ string) ([]byte, string, error) {
	return nil, "", ctx.Err()
}

// BUG-020 regression: Client.Timeout must bound provider work.
func TestTimeoutIsApplied(t *testing.T) {
	c := Client{HTTP: ctxErrGetter{}, Now: fixedNow, Timeout: time.Nanosecond}
	o := c.Enrich(context.Background(), "1.1.1.1")
	if o.Source != "local" {
		t.Fatalf("unexpected source: %+v", o)
	}
	joined := strings.Join(o.Warnings, " ")
	if !strings.Contains(joined, "context deadline exceeded") {
		t.Fatalf("timeout not propagated: %s", joined)
	}
}
