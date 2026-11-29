// Package brand defines the optional, user-configurable brand intelligence
// profiles used by the e-mail detector. It has no dependencies on the rest of
// osintmap so both config and email can share one unambiguous type.
package brand

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// Profile describes one organisation whose identity the analyst wants to
// protect. Built-in brands are kept separately; a profile never removes them.
type Profile struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	OfficialDomains       []string `json:"official_domains,omitempty"`
	RegionalDomains       []string `json:"regional_domains,omitempty"`
	Subsidiaries          []string `json:"subsidiaries,omitempty"`
	EmailDomains          []string `json:"email_domains,omitempty"`
	Keywords              []string `json:"keywords,omitempty"`
	SenderIdentities      []string `json:"sender_identities,omitempty"`
	ImpersonationPatterns []string `json:"impersonation_patterns,omitempty"`
	AuthorizedDomains     []string `json:"authorized_domains,omitempty"`
	Source                string   `json:"source,omitempty"`
	LastVerified          string   `json:"last_verified,omitempty"`
	// Enabled defaults to true when omitted, so a minimal profile works.
	Enabled *bool `json:"enabled,omitempty"`
}

// IsEnabled reports whether this profile should be applied.
func (p Profile) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

var (
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	labelRe = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// Validate checks a profile list before it can influence detection. Limits are
// deliberately small: profiles are analyst configuration, not bulk data.
func Validate(profiles []Profile) error {
	if len(profiles) > 200 {
		return fmt.Errorf("brand_profiles: at most 200 profiles are allowed (got %d)", len(profiles))
	}
	ids := map[string]bool{}
	for i := range profiles {
		p := profiles[i]
		if !idRe.MatchString(p.ID) {
			return fmt.Errorf("brand_profiles[%d]: id %q must be 2-64 lowercase letters, digits, '_' or '-'", i, p.ID)
		}
		if ids[p.ID] {
			return fmt.Errorf("brand_profiles[%d]: duplicate id %q", i, p.ID)
		}
		ids[p.ID] = true
		if strings.TrimSpace(p.Name) == "" || len(p.Name) > 120 {
			return fmt.Errorf("brand_profiles[%d]: name must be 1-120 characters", i)
		}
		if p.LastVerified != "" {
			if _, err := time.Parse("2006-01-02", p.LastVerified); err != nil {
				return fmt.Errorf("brand_profiles[%d]: last_verified must be YYYY-MM-DD", i)
			}
		}
		if len(p.Source) > 200 {
			return fmt.Errorf("brand_profiles[%d]: source is too long", i)
		}
		all := [][]string{p.OfficialDomains, p.RegionalDomains, p.Subsidiaries, p.EmailDomains,
			p.Keywords, p.SenderIdentities, p.ImpersonationPatterns, p.AuthorizedDomains}
		count := 0
		for _, group := range all {
			count += len(group)
			for _, v := range group {
				if strings.TrimSpace(v) == "" || len(v) > 253 {
					return fmt.Errorf("brand_profiles[%d]: empty or over-long value %q", i, v)
				}
			}
		}
		if count > 2000 {
			return fmt.Errorf("brand_profiles[%d]: too many values (%d, limit 2000)", i, count)
		}
		for _, group := range all[:4] {
			for _, d := range group {
				if net.ParseIP(d) != nil || !labelRe.MatchString(strings.TrimSuffix(strings.ToLower(d), ".")) {
					return fmt.Errorf("brand_profiles[%d]: invalid domain %q", i, d)
				}
			}
		}
	}
	return nil
}
