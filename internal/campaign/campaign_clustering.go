// Package campaign groups correlated records into deterministic campaigns.
// Clustering is offline, bounded and explainable: every campaign records the
// shared keys that caused its members to be joined.
package campaign

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"osintmap/internal/correlation"
	"osintmap/internal/scoring"
)

type keySpec struct {
	key    string
	strong bool
}

var replyPrefix = regexp.MustCompile(`(?i)^\s*((re|fw|fwd|aw|wg|sv)\s*:\s*)+`)
var digits = regexp.MustCompile(`\d+`)

func normalizeSubject(s string) string {
	s = strings.ToLower(replyPrefix.ReplaceAllString(strings.ToLower(s), ""))
	s = digits.ReplaceAllString(s, "#")
	return strings.Join(strings.Fields(s), " ")
}

func hostOf(raw string) string {
	v := strings.ReplaceAll(raw, "hxxps[:]//", "https://")
	v = strings.ReplaceAll(v, "hxxp[:]//", "http://")
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func clusterKeys(r correlation.Record) []keySpec {
	var out []keySpec
	add := func(prefix, v string, strong bool) {
		v = strings.TrimSpace(strings.ToLower(v))
		if v == "" {
			return
		}
		out = append(out, keySpec{prefix + ":" + v, strong})
	}
	for _, h := range r.Hashes {
		add("hash", h, true)
	}
	for _, a := range r.Attachments {
		add("attachment", a, true)
	}
	for _, u := range r.URLs {
		if h := hostOf(u); h != "" {
			add("url", h, true)
		}
	}
	add("sender", r.Sender, false)
	if s := normalizeSubject(r.Subject); len(s) >= 8 {
		add("subject", s, false)
	}
	for _, d := range r.Domains {
		add("domain", d, false)
	}
	for _, ip := range r.IPs {
		add("infra", ip, false)
	}
	if !r.Time.IsZero() {
		add("time", r.Time.UTC().Format("2006010215"), false)
	}
	// Behaviour similarity: the number of distinct URL hosts is a coarse but
	// deterministic signature of a mail-generation template.
	if n := len(r.URLs); n > 0 {
		add("behavior", fmt.Sprintf("urls=%d", n), false)
	}
	return out
}

type unionFind struct{ parent []int }

func newUF(n int) *unionFind {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	return &unionFind{parent: p}
}
func (u *unionFind) find(i int) int {
	for u.parent[i] != i {
		u.parent[i] = u.parent[u.parent[i]]
		i = u.parent[i]
	}
	return i
}
func (u *unionFind) union(a, b int) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[rb] = ra
	}
}

const maxClusterGroup = 100

func cluster(records []correlation.Record) (*unionFind, map[int]map[string]bool) {
	uf := newUF(len(records))
	shared := map[int]map[string]bool{}
	note := func(i int, k string) {
		if shared[i] == nil {
			shared[i] = map[string]bool{}
		}
		shared[i][k] = true
	}
	strongIndex := map[string][]int{}
	weakIndex := map[string][]int{}
	weakSets := make([]map[string]bool, len(records))
	for i := range records {
		weakSets[i] = map[string]bool{}
		for _, ks := range clusterKeys(records[i]) {
			if ks.strong {
				strongIndex[ks.key] = append(strongIndex[ks.key], i)
			} else {
				weakIndex[ks.key] = append(weakIndex[ks.key], i)
				weakSets[i][ks.key] = true
			}
		}
	}
	for k, ids := range strongIndex {
		if len(ids) < 2 || len(ids) > maxClusterGroup {
			continue
		}
		for _, i := range ids {
			note(i, k)
			uf.union(ids[0], i)
		}
	}
	for k, ids := range weakIndex {
		if len(ids) < 2 || len(ids) > maxClusterGroup {
			continue
		}
		for a := 0; a < len(ids); a++ {
			for b := a + 1; b < len(ids); b++ {
				i, j := ids[a], ids[b]
				common := 0
				for key := range weakSets[i] {
					if weakSets[j][key] {
						common++
						if common >= 2 {
							break
						}
					}
				}
				if common >= 2 {
					note(i, k)
					note(j, k)
					uf.union(i, j)
				}
			}
		}
	}
	return uf, shared
}

// TimelineEvent is one observable point in a campaign's lifetime.
type TimelineEvent struct {
	Time   time.Time `json:"time"`
	Email  string    `json:"email,omitempty"`
	Case   string    `json:"case,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Campaign is the explainable cluster output required by the v2 contract.
type Campaign struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	Confidence           string             `json:"confidence"`
	Evidence             []scoring.Evidence `json:"evidence,omitempty"`
	Timeline             []TimelineEvent    `json:"timeline,omitempty"`
	AffectedCases        []string           `json:"affected_cases"`
	SharedInfrastructure []string           `json:"shared_infrastructure,omitempty"`
	SharedIndicators     []string           `json:"shared_indicators,omitempty"`
	Members              []string           `json:"members"`
	FirstSeen            time.Time          `json:"first_seen,omitempty"`
	LastSeen             time.Time          `json:"last_seen,omitempty"`
}
