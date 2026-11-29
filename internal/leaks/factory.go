package leaks

import (
	"fmt"
	"strings"

	"osintmap/internal/collect"
	"osintmap/internal/evidence"
)

// DefaultProviders are used when the config does not name any.
var DefaultProviders = []string{"hudsonrock", "proxynova", "local", "hibp"}

// BaseURLs lets tests point providers at mock servers.
type BaseURLs struct{ HudsonRock, ProxyNova, HIBP string }

// NewProviders builds providers by name. Unknown names are an error;
// providers without configuration (no key, no list file) report "skipped".
func NewProviders(names []string, h *collect.HTTP, ev *evidence.Log, hibpKey, localList string, b BaseURLs) ([]Provider, error) {
	if len(names) == 0 {
		names = DefaultProviders
	}
	var out []Provider
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if seen[n] {
			continue
		}
		seen[n] = true
		switch n {
		case "hudsonrock":
			out = append(out, HudsonRock{HTTP: h, Base: b.HudsonRock})
		case "proxynova":
			out = append(out, ProxyNova{HTTP: h, Base: b.ProxyNova})
		case "local":
			out = append(out, Local{Path: localList, Evidence: ev})
		case "hibp":
			out = append(out, HIBP{HTTP: h, Key: hibpKey, Base: b.HIBP})
		default:
			return nil, fmt.Errorf("unknown leak provider %q (use hudsonrock, proxynova, local, hibp)", n)
		}
	}
	return out, nil
}
