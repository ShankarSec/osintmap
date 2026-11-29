package campaign

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"osintmap/internal/correlation"
	"osintmap/internal/scoring"
)

// Engine bounds clustering work on large datasets.
type Engine struct {
	MaxRecords int
}

func (e Engine) limit() int {
	if e.MaxRecords > 0 {
		return e.MaxRecords
	}
	return 3000
}

// Detect clusters records deterministically. A cluster is formed when records
// share a strong key (hash, attachment, URL host) or at least two weak keys
// (sender, subject, domain, infrastructure, time bucket, behaviour).
func (e Engine) Detect(records []correlation.Record) []Campaign {
	if len(records) > e.limit() {
		records = records[:e.limit()]
	}
	uf, shared := cluster(records)
	groups := map[int][]int{}
	for i := range records {
		groups[uf.find(i)] = append(groups[uf.find(i)], i)
	}
	roots := make([]int, 0, len(groups))
	for r := range groups {
		roots = append(roots, r)
	}
	sort.Ints(roots)
	var out []Campaign
	for _, root := range roots {
		idx := groups[root]
		if len(idx) < 2 {
			continue
		}
		c := buildCampaign(records, idx, shared)
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Members) != len(out[j].Members) {
			return len(out[i].Members) > len(out[j].Members)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func buildCampaign(records []correlation.Record, idx []int, shared map[int]map[string]bool) Campaign {
	all := map[string]bool{}
	for _, i := range idx {
		for k := range shared[i] {
			all[k] = true
		}
	}
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var members, cases, infra []string
	caseSeen := map[string]bool{}
	infraSeen := map[string]bool{}
	var events []TimelineEvent
	for _, i := range idx {
		r := records[i]
		id := r.EmailID
		if id == "" {
			id = "case:" + r.CaseID
		}
		members = append(members, id)
		if r.CaseID != "" && !caseSeen[r.CaseID] {
			caseSeen[r.CaseID] = true
			cases = append(cases, r.CaseID)
		}
		for _, ip := range r.IPs {
			if !infraSeen[ip] {
				infraSeen[ip] = true
				infra = append(infra, ip)
			}
		}
		events = append(events, TimelineEvent{Time: r.Time, Email: r.EmailID, Case: r.CaseID})
	}
	sort.Strings(members)
	sort.Strings(cases)
	sort.Strings(infra)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })

	h := sha256.Sum256([]byte(strings.Join(members, "|")))
	id := "C-" + hex.EncodeToString(h[:])[:8]
	name := "Campaign " + id[2:]
	for _, k := range keys {
		if strings.HasPrefix(k, "url:") || strings.HasPrefix(k, "hash:") || strings.HasPrefix(k, "subject:") {
			name = "Campaign " + strings.SplitN(k, ":", 2)[1]
			if len(name) > 80 {
				name = name[:80]
			}
			break
		}
	}
	confidence := "medium"
	for _, k := range keys {
		if strings.HasPrefix(k, "hash:") || strings.HasPrefix(k, "attachment:") || strings.HasPrefix(k, "url:") {
			confidence = "high"
			break
		}
	}
	var evidence []scoring.Evidence
	for i, k := range keys {
		if i >= 12 {
			break
		}
		evidence = append(evidence, scoring.NewEvidence("campaign", "shared-key", k))
	}
	var first, last time.Time
	if len(events) > 0 {
		first, last = events[0].Time, events[len(events)-1].Time
	}
	return Campaign{
		ID: id, Name: name, Confidence: confidence,
		Evidence: evidence, Timeline: events, AffectedCases: cases,
		SharedInfrastructure: infra, SharedIndicators: keys,
		Members: members, FirstSeen: first, LastSeen: last,
	}
}

// Assess emits campaign detections through the shared scoring framework.
func Assess(campaigns []Campaign, subject scoring.Subject) *scoring.RiskAssessment {
	e := scoring.NewEngine(scoring.EngineConfig{
		Name: "campaign-risk", Order: []string{"Campaign"},
		Caps: map[string]int{"Campaign": 30}, MaxScore: 100,
		Sort: scoring.SortPoints,
	})
	for _, c := range campaigns {
		points, conf := 4, scoring.ConfidenceMedium
		if c.Confidence == "high" {
			points, conf = 8, scoring.ConfidenceHigh
		}
		e.Add(scoring.RiskFactor{
			Code: "CAMPAIGN-DETECTED", Category: "Campaign",
			RawPoints: points, Points: points,
			Severity: scoring.SeverityLow, Confidence: conf,
			Text: c.Name, Explanation: "deterministic cluster of " + itoa(len(c.Members)) + " related records",
			Evidence: c.Evidence,
		})
	}
	a := e.Assessment()
	a.Subject = subject
	a.Explanation = scoring.BuildExplanation(a)
	return &a
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	buf := [20]byte{}
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
