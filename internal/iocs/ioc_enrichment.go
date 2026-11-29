package iocs

import (
	"net"
	"strings"

	"osintmap/internal/domain"
)

// Enrichment is deterministic, offline metadata attached to an indicator. It
// never performs network lookups: enrichment must be reproducible in an
// offline investigation.
type Enrichment struct {
	Registrable string   `json:"registrable,omitempty"`
	Host        string   `json:"host,omitempty"`
	IPClass     string   `json:"ip_class,omitempty"`
	Algorithm   string   `json:"algorithm,omitempty"`
	Length      int      `json:"length,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// Enrich adds offline metadata to one indicator and returns it.
func Enrich(in Indicator) Indicator {
	e := &Enrichment{}
	v := in.Value
	switch in.Type {
	case TypeDomain, TypeHostname:
		_, sld, tld := domain.SplitSLD(strings.ReplaceAll(v, "[.]", "."))
		if sld != "" && tld != "" {
			e.Registrable = Display(TypeDomain, sld+"."+tld)
		}
		if strings.Contains(v, "xn--") {
			e.Tags = append(e.Tags, "idn")
		}
	case TypeURL:
		e.Host = Display(TypeDomain, URLHost(v))
		if h := URLHost(v); h != "" {
			_, sld, tld := domain.SplitSLD(h)
			if sld != "" && tld != "" {
				e.Registrable = Display(TypeDomain, sld+"."+tld)
			}
		}
	case TypeIPv4, TypeIPv6:
		if ip := net.ParseIP(strings.ReplaceAll(v, "[.]", ".")); ip != nil {
			e.IPClass = ipClass(ip)
		}
	case TypeMD5, TypeSHA1, TypeSHA256, TypeSHA512:
		e.Algorithm = string(in.Type)
		e.Length = map[Type]int{TypeMD5: 32, TypeSHA1: 40, TypeSHA256: 64, TypeSHA512: 128}[in.Type]
	case TypeFilename:
		e.Length = len(v)
		e.Tags = append(e.Tags, "file")
	}
	in.Enrichment = e
	return in
}

func ipClass(ip net.IP) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate():
		return "private"
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return "link-local"
	case ip.IsMulticast():
		return "multicast"
	case ip.To4() != nil:
		return "global"
	default:
		return "global-v6"
	}
}

// EnrichAll enriches every indicator in place-safe copy form.
func EnrichAll(items []Indicator) []Indicator {
	out := make([]Indicator, len(items))
	for i, in := range items {
		out[i] = Enrich(in)
	}
	return out
}
