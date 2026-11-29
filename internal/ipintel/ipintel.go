// Package ipintel adds IP and ASN intelligence to OSINTMap. It is additive:
// existing domain scans are untouched, and every enrichment is source-attributed
// with explicit observed/reported/inferred separation.
package ipintel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/model"
)

// Classification is the local, deterministic analysis of an address. It is
// always "observed" (derived from the literal), never provider-reported.
type Classification struct {
	Version     string `json:"version"`  // ipv4 | ipv6 | invalid
	Category    string `json:"category"` // public | private | loopback | link-local | multicast | cgnat | unique-local | documentation | benchmark | reserved | unspecified | invalid
	GloballyOK  bool   `json:"globally_ok"`
	Explanation string `json:"explanation"`
}

// NetworkInfo is provider-reported network data (RDAP / RIPEstat).
type NetworkInfo struct {
	Prefix      string `json:"prefix,omitempty"`
	Name        string `json:"name,omitempty"`
	Country     string `json:"country,omitempty"`
	RIR         string `json:"rir,omitempty"`
	Source      string `json:"source"`
	ProviderRaw []byte `json:"-"`
}

// ASNInfo is provider-reported autonomous-system data.
type ASNInfo struct {
	Number  string `json:"number,omitempty"`
	Name    string `json:"name,omitempty"`
	Country string `json:"country,omitempty"`
	Source  string `json:"source"`
}

// Observation is one enriched IP address. Facts and provider reports are kept
// apart so a weak report can never be presented as an observed fact.
type Observation struct {
	IP             string           `json:"ip"`
	Classification Classification   `json:"classification"`
	PTR            []string         `json:"ptr,omitempty"` // observed via reverse DNS
	PTRStatus      string           `json:"ptr_status"`    // ok | no-ptr | error | not-attempted
	Network        *NetworkInfo     `json:"network,omitempty"`
	ASN            *ASNInfo         `json:"asn,omitempty"`
	Source         string           `json:"source"` // local | rdap+ripestat | local
	CollectedAt    time.Time        `json:"collected_at"`
	Evidence       []model.Evidence `json:"evidence,omitempty"`
	Warnings       []string         `json:"warnings,omitempty"`
	Limitations    []string         `json:"limitations,omitempty"`
}

// LookupAddr is the reverse-DNS function used by Client. net.Resolver.LookupAddr
// satisfies it; tests supply a fake.
type LookupAddr func(ctx context.Context, addr string) ([]string, error)

// Getter is satisfied by *collect.HTTP.Get.
type Getter interface {
	Get(ctx context.Context, source, rawURL string) ([]byte, string, error)
}

// Client enriches IP addresses. Provider base URLs are fixed constants: no
// untrusted configuration can redirect requests to an internal service.
type Client struct {
	Lookup  LookupAddr
	HTTP    Getter
	Now     func() time.Time
	Timeout time.Duration
}

const (
	rdapBase = "https://rdap.org/ip/"
	// prefix-overview is the documented RIPEstat data call that exists today;
	// "ip-info" returns data_call_status=unsupported (HTTP 404).
	ripeStatBase = "https://stat.ripe.net/data/prefix-overview/data.json?resource="
)

// Classify performs only local analysis; it never uses the network.
func Classify(value string) Classification {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return Classification{"invalid", "invalid", false, "not a valid IPv4 or IPv6 address"}
	}
	c := Classification{Version: "ipv6", Category: "public", GloballyOK: true}
	if v4 := ip.To4(); v4 != nil {
		c.Version = "ipv4"
		c.Category, c.GloballyOK = classifyIPv4(v4)
	} else {
		c.Category, c.GloballyOK = classifyIPv6(ip)
	}
	c.Explanation = fmt.Sprintf("%s %s: %s", c.Version, c.Category, explanation(c.Category))
	return c
}

func classifyIPv4(ip net.IP) (string, bool) {
	a, b, c, d := ip[0], ip[1], ip[2], ip[3]
	switch {
	case a == 0:
		return "reserved", false
	case a == 10:
		return "private", false
	case a == 100 && b&0xc0 == 64:
		return "cgnat", false
	case a == 127:
		return "loopback", false
	case a == 169 && b == 254:
		return "link-local", false
	case a == 172 && b >= 16 && b <= 31:
		return "private", false
	case a == 192 && b == 0 && c == 0:
		return "reserved", false
	case a == 192 && b == 0 && c == 2:
		return "documentation", false
	case a == 192 && b == 168:
		return "private", false
	case a == 198 && (b == 18 || b == 19):
		return "benchmark", false
	case a == 198 && b == 51 && c == 100:
		return "documentation", false
	case a == 203 && b == 0 && c == 113:
		return "documentation", false
	case a >= 224 && a <= 239:
		return "multicast", false
	case a >= 240:
		return "reserved", false
	case a == 255 && b == 255 && c == 255 && d == 255:
		return "reserved", false
	}
	if !collect.IsPublicIP(ip) {
		return "reserved", false
	}
	return "public", true
}

func classifyIPv6(ip net.IP) (string, bool) {
	if ip.IsLoopback() {
		return "loopback", false
	}
	if ip.IsUnspecified() {
		return "unspecified", false
	}
	if ip.IsMulticast() {
		return "multicast", false
	}
	if ip.IsLinkLocalUnicast() {
		return "link-local", false
	}
	if isULA(ip) {
		return "unique-local", false
	}
	if isDocumentation6(ip) {
		return "documentation", false
	}
	if !collect.IsPublicIP(ip) {
		return "reserved", false
	}
	return "public", true
}

func isULA(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc
}

func isDocumentation6(ip net.IP) bool {
	return len(ip) >= 4 && ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8
}

func explanation(category string) string {
	switch category {
	case "public":
		return "globally routable unicast; no ownership is inferred"
	case "private", "unique-local", "cgnat":
		return "internal-use range; never contact it from an untrusted target"
	case "loopback":
		return "local host only"
	case "link-local":
		return "valid only on the local network segment"
	case "multicast":
		return "multicast destination, not a host address"
	case "documentation", "benchmark":
		return "reserved for documentation/benchmark use"
	case "reserved", "unspecified", "invalid":
		return "not a usable public host address"
	}
	return "unknown classification"
}

// Enrich performs local classification and, when Lookup/HTTP are configured,
// passive reverse DNS, IP RDAP and RIPEstat ASN lookups. Provider failures are
// recorded as warnings; they never produce invented data or abort the caller.
func (c Client) Enrich(ctx context.Context, value string) Observation {
	// BUG-020: Timeout was declared and set by the CLI but never applied, so
	// a stalled resolver or provider could block the command indefinitely.
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}
	o := Observation{IP: value, Classification: Classify(value), CollectedAt: now,
		PTRStatus: "not-attempted", Source: "local",
		Limitations: []string{
			"Classification is derived from the address literal, not from a provider.",
			"PTR names are reported by the resolver and may be stale or attacker-influenced.",
			"An ASN or shared prefix does not establish ownership or malicious intent.",
		}}
	if o.Classification.Version == "invalid" {
		o.Warnings = append(o.Warnings, "address could not be parsed; enrichment skipped")
		return o
	}

	if c.Lookup != nil {
		names, err := c.Lookup(ctx, value)
		if err != nil {
			o.PTRStatus = "error"
			o.Warnings = append(o.Warnings, "reverse DNS failed: "+err.Error())
		} else {
			sort.Strings(names)
			o.PTR = names
			if len(names) == 0 {
				o.PTRStatus = "no-ptr"
			} else {
				o.PTRStatus = "ok"
			}
		}
	}
	if getterNil(c.HTTP) || o.Classification.Category != "public" {
		if o.Classification.Category != "public" {
			o.Warnings = append(o.Warnings, "provider enrichment skipped for a non-public address")
		}
		return o
	}

	// BUG-019: the provenance label must describe providers that actually
	// contributed data, not providers whose HTTP call merely returned.
	rdapOK, ripeOK := false, false

	// IP RDAP: network range and registration name.
	raw, id, err := c.HTTP.Get(ctx, "ip-rdap", rdapBase+url.PathEscape(value))
	if err != nil {
		o.Warnings = append(o.Warnings, "IP RDAP failed: "+err.Error())
	} else {
		o.Evidence = append(o.Evidence, model.Evidence{Kind: "rdap", Source: "ip-rdap", Target: rdapBase + value,
			FetchedAt: now, Status: "ok", Bytes: len(raw), SHA256: evidenceHash(raw), Note: "evidence id " + id})
		var doc struct {
			Name         string `json:"name"`
			Handle       string `json:"handle"`
			StartAddress string `json:"startAddress"`
			EndAddress   string `json:"endAddress"`
			Country      string `json:"country"`
		}
		if jerr := json.Unmarshal(raw, &doc); jerr != nil {
			o.Warnings = append(o.Warnings, "IP RDAP response was not JSON: "+jerr.Error())
		} else {
			n := &NetworkInfo{Name: doc.Name, Country: doc.Country, Source: "rdap.org"}
			if doc.StartAddress != "" && doc.EndAddress != "" {
				n.Prefix = doc.StartAddress + " – " + doc.EndAddress
			} else if doc.Handle != "" {
				n.Prefix = doc.Handle
			}
			if n.Name != "" || n.Prefix != "" {
				o.Network = n
				rdapOK = true
			}
		}
	}

	// RIPEstat: ASN, prefix, RIR and country (documented public API).
	raw, id, err = c.HTTP.Get(ctx, "ripestat", ripeStatBase+url.QueryEscape(value))
	if err != nil {
		o.Warnings = append(o.Warnings, "RIPEstat failed: "+err.Error())
		o.Source = sourceLabel(rdapOK, ripeOK)
		return o
	}
	o.Evidence = append(o.Evidence, model.Evidence{Kind: "http", Source: "ripestat", Target: ripeStatBase + value,
		FetchedAt: now, Status: "ok", Bytes: len(raw), SHA256: evidenceHash(raw), Note: "evidence id " + id})
	var ripe struct {
		Status string `json:"status"`
		Data   struct {
			Resource  string `json:"resource"`
			Announced bool   `json:"announced"`
			ASNs      []struct {
				ASN    json.Number `json:"asn"`
				Holder string      `json:"holder"`
			} `json:"asns"`
		} `json:"data"`
	}
	if jerr := json.Unmarshal(raw, &ripe); jerr != nil || !strings.EqualFold(ripe.Status, "OK") {
		o.Warnings = append(o.Warnings, "RIPEstat response rejected (status or JSON)")
		o.Source = sourceLabel(rdapOK, ripeOK)
		return o
	}
	ripeOK = true
	if o.Network == nil {
		o.Network = &NetworkInfo{Source: "ripestat"}
	}
	if o.Network.Prefix == "" && ripe.Data.Resource != "" {
		o.Network.Prefix = ripe.Data.Resource
		if !ripe.Data.Announced {
			o.Network.Prefix += " (not announced; aligned to less-specific)"
		}
	}
	if len(ripe.Data.ASNs) > 0 {
		a := ripe.Data.ASNs[0]
		num := a.ASN.String()
		if num != "" && !strings.HasPrefix(strings.ToUpper(num), "AS") {
			num = "AS" + num
		}
		o.ASN = &ASNInfo{Number: num, Name: a.Holder, Source: "ripestat"}
	}
	o.Source = sourceLabel(rdapOK, ripeOK)
	return o
}

// sourceLabel reports only the providers that contributed usable data.
func sourceLabel(rdapOK, ripeOK bool) string {
	switch {
	case rdapOK && ripeOK:
		return "rdap+ripestat"
	case rdapOK:
		return "rdap"
	case ripeOK:
		return "ripestat"
	default:
		return "local"
	}
}

// getterNil also detects a typed-nil pointer stored in the interface, which
// would otherwise panic on the first provider call.
func getterNil(g Getter) bool {
	if g == nil {
		return true
	}
	v := reflect.ValueOf(g)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface:
		return v.IsNil()
	}
	return false
}

func evidenceHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
