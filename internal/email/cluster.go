package email

import (
	"sort"
	"strings"
)

// clusterTypes are the indicator kinds that may link two e-mails.
var clusterTypes = map[string]bool{"ip": true, "rp-domain": true, "subject": true, "url-domain": true, "sha256": true}

// weakType marks indicators that identify shared infrastructure, not an actor.
var weakType = map[string]bool{"ip": true, "rp-domain": true}

// ClusterMinScore: e-mails scoring below this never join a campaign.
const ClusterMinScore = SuspiciousFrom

// Cluster groups e-mails into campaigns. It is deterministic: the same set
// of results always produces the same campaigns with the same IDs, whatever
// the order of the input. Two e-mails are in the same campaign when they
// share at least one indicator hash (sending IP, Return-Path domain,
// normalised subject, URL domain or attachment SHA-256); membership is
// transitive (union-find). Result.Campaign is set on every member.
func Cluster(results []*Result) []Campaign {
	var cand []*Result
	for _, r := range results {
		if r.Error == "" && r.Score >= ClusterMinScore {
			cand = append(cand, r)
		}
	}
	sort.Slice(cand, func(i, j int) bool { return cand[i].ID < cand[j].ID })
	parent := make([]int, len(cand))
	for i := range parent {
		parent[i] = i
	}
	find := func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		if ra > rb { // smaller index is the root: order independent
			ra, rb = rb, ra
		}
		parent[rb] = ra
	}
	// Strong indicators (a URL domain, an attachment hash or a subject template)
	// link mails on their own. Weak ones (a sending IP or bounce domain) are
	// shared by every customer of a mail service, so they only link two mails
	// that also share a second, different indicator type; and a weak
	// indicator seen on many mails is treated as shared infrastructure.
	const maxWeakGroup = 25
	members := map[string][]int{}
	display := map[string]Indicator{}
	for i, r := range cand {
		seen := map[string]bool{}
		for _, ind := range r.Indicators {
			if !clusterTypes[ind.Type] || seen[ind.Hash] {
				continue
			}
			seen[ind.Hash] = true
			display[ind.Hash] = ind
			members[ind.Hash] = append(members[ind.Hash], i)
		}
	}
	weakTypes := map[[2]int]map[string]bool{}
	hashes := make([]string, 0, len(members))
	for h := range members {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	for _, h := range hashes {
		m := members[h]
		if len(m) < 2 {
			continue
		}
		if !weakType[display[h].Type] {
			for _, j := range m[1:] {
				union(m[0], j)
			}
			continue
		}
		if len(m) > maxWeakGroup {
			continue
		}
		for a := 0; a < len(m); a++ {
			for b := a + 1; b < len(m); b++ {
				k := [2]int{m[a], m[b]}
				if weakTypes[k] == nil {
					weakTypes[k] = map[string]bool{}
				}
				weakTypes[k][display[h].Type] = true
			}
		}
	}
	for k, ts := range weakTypes {
		if len(ts) >= 2 {
			union(k[0], k[1])
		}
	}
	groups := map[int][]int{}
	for i := range cand {
		groups[find(i)] = append(groups[find(i)], i)
	}
	var out []Campaign
	for _, idxs := range groups {
		if len(idxs) < 2 {
			continue
		}
		c := Campaign{Size: len(idxs)}
		count := map[string]int{}
		for _, i := range idxs {
			r := cand[i]
			c.Emails = append(c.Emails, r.ID)
			if r.Score > c.MaxScore {
				c.MaxScore = r.Score
			}
			if r.Date != "" {
				if c.FirstDate == "" || r.Date < c.FirstDate {
					c.FirstDate = r.Date
				}
				if r.Date > c.LastDate {
					c.LastDate = r.Date
				}
			}
			seen := map[string]bool{}
			for _, ind := range r.Indicators {
				if clusterTypes[ind.Type] && !seen[ind.Hash] {
					seen[ind.Hash] = true
					count[ind.Hash]++
				}
			}
		}
		sort.Strings(c.Emails)
		for h, n := range count {
			if n >= 2 {
				d := display[h]
				c.Shared = append(c.Shared, SharedIndicator{Type: d.Type, Value: d.Value, Hash: h, Count: n})
			}
		}
		sort.Slice(c.Shared, func(i, j int) bool {
			a, b := c.Shared[i], c.Shared[j]
			if a.Count != b.Count {
				return a.Count > b.Count
			}
			if a.Type != b.Type {
				return a.Type < b.Type
			}
			return a.Hash < b.Hash
		})
		c.ID = "C-" + sha(strings.Join(c.Emails, ","))[:8]
		c.Verdict = Verdict(c.MaxScore)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Size != out[j].Size {
			return out[i].Size > out[j].Size
		}
		return out[i].ID < out[j].ID
	})
	byID := map[string]string{}
	for _, c := range out {
		for _, e := range c.Emails {
			byID[e] = c.ID
		}
	}
	for _, r := range results {
		r.Campaign = byID[r.ID]
	}
	return out
}
