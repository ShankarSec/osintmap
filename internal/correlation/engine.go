// Package correlation performs platform-wide correlation across cases,
// e-mails, domains, investigations and campaigns. It reuses the IOC graph
// vocabulary and the shared scoring framework; it does not create a new score.
package correlation

import (
	"sort"
	"strings"
	"time"

	"osintmap/internal/scoring"
)

// Record is one correlation input. It contains only identifiers and defanged
// indicators: no message bodies or attachments are retained.
type Record struct {
	CaseID      string
	EmailID     string
	CampaignID  string
	Subject     string
	Sender      string
	Domains     []string
	IPs         []string
	URLs        []string
	Hashes      []string
	Attachments []string
	Time        time.Time
}

// Finding is one cross-object correlation.
type Finding struct {
	Kind       string             `json:"kind"` // cross-case | cross-email | cross-domain | cross-investigation | cross-campaign
	Key        string             `json:"key"`  // defanged shared indicator
	From       string             `json:"from"`
	To         string             `json:"to"`
	Reason     string             `json:"reason"`
	Confidence string             `json:"confidence"`
	Evidence   []scoring.Evidence `json:"evidence,omitempty"`
}

// Engine correlates records through an inverted index so large datasets do
// not require an O(n²) scan.
type Engine struct {
	MaxRecords int
}

func (e Engine) limit() int {
	if e.MaxRecords > 0 {
		return e.MaxRecords
	}
	return 5000
}

func keys(r Record) []string {
	var out []string
	add := func(prefix, v string) {
		if v == "" {
			return
		}
		out = append(out, prefix+":"+strings.ToLower(v))
	}
	add("domain", r.Sender)
	for _, v := range r.Domains {
		add("domain", v)
	}
	for _, v := range r.IPs {
		add("ip", v)
	}
	for _, v := range r.URLs {
		add("url", v)
	}
	for _, v := range r.Hashes {
		add("hash", v)
	}
	for _, v := range r.Attachments {
		add("attachment", v)
	}
	return out
}

// Correlate returns deterministic findings and a shared-scoring assessment.
func (e Engine) Correlate(records []Record, subject scoring.Subject) ([]Finding, *scoring.RiskAssessment) {
	if len(records) > e.limit() {
		records = records[:e.limit()]
	}
	index := map[string][]int{}
	for i, r := range records {
		for _, k := range keys(r) {
			index[k] = append(index[k], i)
		}
	}
	seen := map[string]bool{}
	var findings []Finding
	engine := scoring.NewEngine(scoring.EngineConfig{
		Name: "correlation", Order: []string{"Correlation"},
		Caps: map[string]int{"Correlation": 40}, MaxScore: 100,
		Sort: scoring.SortPoints,
	})
	for _, k := range sortedKeys(index) {
		ids := index[k]
		if len(ids) < 2 {
			continue
		}
		for i := 0; i < len(ids) && i < 64; i++ {
			for j := i + 1; j < len(ids) && j < 64; j++ {
				a, b := records[ids[i]], records[ids[j]]
				if a.EmailID == b.EmailID {
					continue
				}
				kind := classify(a, b)
				from, to := label(a), label(b)
				if from > to {
					from, to = to, from
				}
				id := kind + "|" + from + "|" + to + "|" + k
				if seen[id] {
					continue
				}
				seen[id] = true
				conf := "medium"
				points := 3
				if strings.HasPrefix(k, "hash:") || strings.HasPrefix(k, "url:") {
					conf, points = "high", 8
				}
				f := Finding{
					Kind: kind, Key: strings.TrimPrefix(k, strings.SplitN(k, ":", 2)[0]+":"),
					From: from, To: to,
					Reason:     "shared " + strings.SplitN(k, ":", 2)[0] + " across " + kind,
					Confidence: conf,
					Evidence: []scoring.Evidence{
						scoring.NewEvidence("correlation", from, k),
						scoring.NewEvidence("correlation", to, k),
					},
				}
				findings = append(findings, f)
				engine.Add(scoring.RiskFactor{
					Code:     "CORR-" + strings.ToUpper(strings.ReplaceAll(kind, "-", "")),
					Category: "Correlation", RawPoints: points, Points: points,
					Severity: scoring.SeverityLow, Confidence: scoring.ParseConfidence(conf),
					Text: f.Reason, Explanation: f.Reason, Evidence: f.Evidence,
				})
			}
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Kind != findings[j].Kind {
			return findings[i].Kind < findings[j].Kind
		}
		if findings[i].From != findings[j].From {
			return findings[i].From < findings[j].From
		}
		return findings[i].Key < findings[j].Key
	})
	a := engine.Assessment()
	a.Subject = subject
	a.Explanation = scoring.BuildExplanation(a)
	return findings, &a
}

func sortedKeys(m map[string][]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func label(r Record) string {
	if r.EmailID != "" {
		return "email:" + r.EmailID
	}
	return "case:" + r.CaseID
}

func classify(a, b Record) string {
	if a.CaseID != b.CaseID {
		if a.EmailID != "" && b.EmailID != "" {
			return "cross-investigation"
		}
		return "cross-case"
	}
	if a.CampaignID != "" && a.CampaignID == b.CampaignID {
		return "cross-campaign"
	}
	if a.EmailID != b.EmailID {
		return "cross-email"
	}
	return "cross-domain"
}
