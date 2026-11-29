package scan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"osintmap/internal/config"
	"osintmap/internal/ipintel"
	"osintmap/internal/logger"
	"osintmap/internal/model"
)

// ipIntelFindings enriches the unique public IPs observed in a scan. It is
// opt-in: by default no additional provider traffic is generated. Every
// provider result is attributed and the limitations are explicit.
func ipIntelFindings(ctx context.Context, snap *model.Snapshot, cfg config.Config, timeout time.Duration, h ipintel.Getter, log *logger.Logger, now time.Time) []model.Finding {
	seen := map[string]bool{}
	var ips []string
	for _, a := range snap.Assets {
		for _, ip := range a.DNS.IPs() {
			c := ipintel.Classify(ip)
			if c.Category == "public" && !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	sort.Strings(ips)
	if len(ips) == 0 {
		return nil
	}
	resolver := &net.Resolver{}
	if cfg.DNSServer != "" {
		server := cfg.DNSServer
		if !strings.Contains(server, ":") {
			server = net.JoinHostPort(server, "53")
		}
		resolver.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", server)
		}
	}
	client := ipintel.Client{
		Lookup: func(ctx context.Context, addr string) ([]string, error) { return resolver.LookupAddr(ctx, addr) },
		HTTP:   h,
		Now:    func() time.Time { return now },
	}
	var out []model.Finding
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		o := client.Enrich(ctx, ip)
		detail := fmt.Sprintf("%s (%s). Source: %s. Collected %s.", o.Classification.Explanation,
			o.Classification.Category, o.Source, o.CollectedAt.Format(time.RFC3339))
		if o.ASN != nil {
			detail += fmt.Sprintf(" Provider-reported ASN: %s %s (%s).", o.ASN.Number, o.ASN.Name, o.ASN.Source)
		}
		if o.Network != nil {
			detail += fmt.Sprintf(" Network: %s %s (%s).", o.Network.Prefix, o.Network.Name, o.Network.Source)
		}
		for _, w := range o.Warnings {
			detail += " Warning: " + w
		}
		out = append(out, model.Finding{
			ID:             "IP-" + strings.NewReplacer(".", "-", ":", "-", "%", "-").Replace(ip),
			Severity:       model.SevInfo,
			Category:       "ipintel",
			Asset:          snap.Domain,
			Title:          "IP infrastructure observation: " + ip,
			Detail:         detail,
			Recommendation: "Treat shared ASN/prefix/hosting as weak evidence; verify ownership independently.",
			Confidence:     "high",
		})
		if log != nil {
			log.Verbosef("ipintel %s: %s", ip, o.Classification.Explanation)
		}
	}
	return out
}
