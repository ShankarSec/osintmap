package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/defang"
	"osintmap/internal/evidence"
	"osintmap/internal/ipintel"
	"osintmap/internal/ipstore"
)

// cmdIPIntel enriches one IP address using passive, public sources. It never
// contacts the address itself; only reverse DNS, IP RDAP and RIPEstat are used.
func cmdIPIntel(args []string, stdout, stderr io.Writer) int {
	fs := newFS("ipintel", stderr)
	var c common
	c.bind(fs)
	noNet := fs.Bool("no-net", false, "local classification and reverse DNS only (no provider requests)")
	pos, code, ok := parseOrExit(fs, args, 1, "osintmap ipintel <ip> [--no-net]", stderr)
	if !ok {
		return code
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	value := strings.TrimSpace(pos[0])
	cl := ipintel.Classify(value)
	if cl.Version == "invalid" {
		log.Errorf("%q is not a valid IP address", value)
		return 2
	}

	timeout := time.Duration(cfg.TimeoutSec) * time.Second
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
		Lookup:  func(ctx context.Context, addr string) ([]string, error) { return resolver.LookupAddr(ctx, addr) },
		Timeout: timeout,
		Now:     time.Now,
	}
	if !*noNet {
		h := collect.NewHTTP(timeout, cfg.UserAgent, time.Duration(cfg.RateLimitMs)*time.Millisecond, nil, evidence.NewLog())
		h.RestrictPrivate = true // provider URLs are hard-coded; still guard post-DNS
		client.HTTP = h
	}

	ctx, stop := signalContext()
	defer stop()
	obs := client.Enrich(ctx, value)

	// Every IP scan is persisted in the centralised data directory, regardless
	// of the directory the command was launched from. A failed save is a failed
	// command: never present an unsaved result as successfully stored.
	dir, scanID, err := ipstore.Save(cfg.DataDir, obs)
	if err != nil {
		log.Errorf("ip scan was collected but could not be saved: %v", err)
		return 1
	}
	log.Resultf("saved IP scan %s to %s", scanID, dir)

	log.Resultf("%s: %s %s (globally routable: %t)", obs.IP, obs.Classification.Version,
		obs.Classification.Category, obs.Classification.GloballyOK)
	log.Detailf("  explanation: %s", obs.Classification.Explanation)
	log.Detailf("  collected:   %s", obs.CollectedAt.Format(time.RFC3339))
	log.Detailf("  source:      %s", obs.Source)
	switch obs.PTRStatus {
	case "ok":
		for _, p := range obs.PTR {
			log.Detailf("  PTR:         %s", defang.Domain(p))
		}
	case "no-ptr":
		log.Detailf("  PTR:         no reverse record")
	default:
		log.Detailf("  PTR:         %s", obs.PTRStatus)
	}
	if n := obs.Network; n != nil {
		log.Detailf("  network:     %s %s %s %s [source %s]", n.Prefix, n.Name, n.Country, n.RIR, n.Source)
	}
	if a := obs.ASN; a != nil {
		log.Detailf("  ASN:         %s %s %s [source %s]", a.Number, a.Name, a.Country, a.Source)
	}
	for _, w := range obs.Warnings {
		log.Detailf("  warning:     %s", w)
	}
	for _, l := range obs.Limitations {
		log.Detailf("  limitation:  %s", l)
	}
	return 0
}
