package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// DefaultDoH is the JSON DNS-over-HTTPS endpoint used to confirm NXDOMAIN.
const DefaultDoH = "https://cloudflare-dns.com/dns-query"

// Takeover signal classes. Which evidence makes a dangling CNAME claimable
// differs per provider; treating them all alike is what produced false
// positives (BUG-002).
const (
	SignalNone        = iota // not claimable through a dangling DNS name
	SignalNX                 // the CNAME target is deleted (NXDOMAIN) when claimable
	SignalNXAmbiguous        // NXDOMAIN observed, but may indicate a disabled/empty
	// resource that is still owned (e.g. Traffic Manager
	// profile with zero endpoints). Cannot confirm
	// claimability without provider API access.
	SignalHTTP // the target keeps resolving; only an HTTP fingerprint
	// shows it is unclaimed
)

// nxProviders are those where a deleted resource makes the target NXDOMAIN
// AND the name can be re-registered by anyone.
var nxProviders = map[string]bool{
	"Azure App Service":     true,
	"Azure Cloud Service":   true,
	"Azure Blob Storage":    true,
	"Azure CDN":             true,
	"AWS Elastic Beanstalk": true,
}

// ambiguousNXProviders return NXDOMAIN for both "deleted" and "disabled but
// still owned" resources. Without provider API access, NXDOMAIN here does NOT
// confirm claimability.
var ambiguousNXProviders = map[string]bool{
	"Azure Traffic Manager": true,
}

// ProviderSignal classifies a CNAME target by the takeover signal that applies.
func ProviderSignal(target string) (name string, signal int, ok bool) {
	name, takeover, ok := ProviderForCNAME(target)
	switch {
	case !ok:
		return "", SignalNone, false
	case !takeover:
		return name, SignalNone, true
	case nxProviders[name]:
		return name, SignalNX, true
	case ambiguousNXProviders[name]:
		return name, SignalNXAmbiguous, true
	default:
		return name, SignalHTTP, true
	}
}

// ConfirmNXDOMAIN asks a DoH resolver about name. It returns "nxdomain"
// (RCODE 3 with no CNAME in the answer), "exists" (RCODE 0, or any RCODE with
// a CNAME in the answer — the name is alive even if the final target is gone)
// or "unknown" (any error, SERVFAIL, or unusable reply).
func ConfirmNXDOMAIN(ctx context.Context, h *HTTP, base, name string) (status, evID string) {
	if base == "" {
		base = DefaultDoH
	}
	u := base + "?name=" + url.QueryEscape(strings.TrimSuffix(name, ".")) + "&type=A"
	one := 1
	body, id, err := h.GetOpts(ctx, "doh", u, Opts{
		Headers: map[string]string{"Accept": "application/dns-json"},
		Retries: &one,
		Validate: func(b []byte) error {
			var r struct{ Status *int }
			if err := json.Unmarshal(b, &r); err != nil || r.Status == nil {
				return fmt.Errorf("not a DoH JSON answer")
			}
			return nil
		},
	})
	if err != nil {
		return "unknown", id
	}
	var r struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int `json:"type"`
		} `json:"Answer"`
	}
	_ = json.Unmarshal(body, &r)

	for _, a := range r.Answer {
		if a.Type == 5 {
			return "exists", id
		}
	}

	switch r.Status {
	case 3:
		return "nxdomain", id
	case 0:
		return "exists", id
	}
	return "unknown", id
}
