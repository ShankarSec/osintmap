package web

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"osintmap/internal/apiv2"
	"osintmap/internal/correlate"
	"osintmap/internal/defang"
)

// v2Provider adapts existing stores to the read-only v2 contract. No new
// storage is introduced and no legacy response shape is changed.
type v2Provider struct{ s *Server }

func toRecord(v any) apiv2.Record {
	b, err := json.Marshal(v)
	if err != nil {
		return apiv2.Record{}
	}
	var out apiv2.Record
	if err := json.Unmarshal(b, &out); err != nil {
		return apiv2.Record{}
	}
	return out
}

func (p v2Provider) Collection(name string) ([]apiv2.Record, error) {
	var out []apiv2.Record
	var err error
	switch name {
	case "cases":
		out = p.cases()
	case "ips":
		out = p.ips()
	case "reports":
		out = p.reports()
	case "evidence":
		out = p.evidence()
	case "correlation", "story":
		out = p.correlations(name)
	case "mitre":
		out = p.mitre()
	case "emails", "authentication", "iocs", "campaigns":
		out, err = p.emails(name)
		if err != nil {
			return nil, err
		}
	}
	// BUG-002: stored artefacts (notably e-mail results.json) are not
	// guaranteed to be defanged. The v2 contract promises defanged indicators
	// for every collection, so enforce it at the single output boundary.
	for i := range out {
		out[i] = defangRecord(out[i])
	}
	return out, nil
}

// defangRecord applies the shared defang contract to every string value in a
// v2 row, including nested maps and slices. It is a pure transformation.
func defangRecord(r apiv2.Record) apiv2.Record {
	out := make(apiv2.Record, len(r))
	for k, v := range r {
		out[k] = defangValue(v)
	}
	return out
}

func defangValue(v any) any {
	switch x := v.(type) {
	case string:
		return defang.Text(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = defangValue(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = defangValue(val)
		}
		return out
	default:
		return v
	}
}

func (p v2Provider) cases() []apiv2.Record {
	var out []apiv2.Record
	for _, b := range p.s.allScans() {
		risk := 0
		level := ""
		if b.Snap.Risk != nil {
			risk, level = b.Snap.Risk.Overall, b.Snap.Risk.Level
		}
		out = append(out, apiv2.Record{
			"id": b.Entry.ID, "case_id": b.Entry.ID, "domain": defang.Domain(b.Domain),
			"risk": risk, "level": level, "time": b.Entry.Time.UTC().Format("2006-01-02T15:04:05Z"),
			"title":    "Attack surface scan for " + defang.Domain(b.Domain),
			"findings": len(b.Snap.Findings), "evidence": len(b.Snap.Evidence),
		})
	}
	return out
}

// ips projects already-persisted IP investigations (data/scans/ip/*/scan.json)
// into the mission-first IP view. No new collection or storage is introduced.
func (p v2Provider) ips() []apiv2.Record {
	root := filepath.Join(p.s.Store.Dir, "scans", "ip")
	des, _ := os.ReadDir(root)
	var out []apiv2.Record
	for _, de := range des {
		if !de.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, de.Name(), "scan.json"))
		if err != nil {
			continue
		}
		var scan struct {
			ID          string `json:"id"`
			Target      string `json:"target"`
			Status      string `json:"status"`
			Created     string `json:"created_at"`
			Observation struct {
				IP             string `json:"ip"`
				Classification struct {
					Category string `json:"category"`
				} `json:"classification"`
				PTR     []string `json:"ptr"`
				Network *struct {
					Prefix  string `json:"prefix"`
					Name    string `json:"name"`
					Country string `json:"country"`
					RIR     string `json:"rir"`
					Source  string `json:"source"`
				} `json:"network"`
				ASN *struct {
					Number  string `json:"number"`
					Name    string `json:"name"`
					Country string `json:"country"`
				} `json:"asn"`
				Source      string   `json:"source"`
				Warnings    []string `json:"warnings"`
				Limitations []string `json:"limitations"`
				Collected   string   `json:"collected_at"`
			} `json:"observation"`
		}
		if err := json.Unmarshal(b, &scan); err != nil {
			continue
		}
		o := scan.Observation
		risk := 0
		switch o.Classification.Category {
		case "public":
			risk = 25
		case "reserved", "multicast", "cgnat":
			risk = 10
		}
		if len(o.Warnings) > 0 {
			risk += 25
		}
		if risk > 100 {
			risk = 100
		}
		geo, asn, whois, threat := "", "", "", "none recorded"
		if o.Network != nil {
			geo = o.Network.Country
			whois = strings.TrimSpace(o.Network.Name + " " + o.Network.RIR + " " + o.Network.Prefix)
		}
		if o.ASN != nil {
			asn = strings.TrimSpace(o.ASN.Number + " " + o.ASN.Name)
			if o.ASN.Country != "" {
				geo = strings.TrimSpace(geo + " " + o.ASN.Country)
			}
		}
		if len(o.Warnings) > 0 {
			threat = strings.Join(o.Warnings, "; ")
		} else if len(o.Limitations) > 0 {
			threat = "limitations: " + strings.Join(o.Limitations, "; ")
		}
		when := scan.Created
		if o.Collected != "" {
			when = o.Collected
		}
		out = append(out, apiv2.Record{
			"id": scan.ID, "case_id": scan.ID,
			"ip": defang.Domain(o.IP), "risk": risk,
			"reputation":  strings.TrimSpace(scan.Status + " " + o.Source),
			"geolocation": defang.Text(geo), "asn": defang.Text(asn),
			"whois": defang.Text(whois), "threat": defang.Text(threat),
			"report_id": scan.ID, "time": when,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return valueString(out[i], "id") < valueString(out[j], "id")
	})
	return out
}

func (p v2Provider) reports() []apiv2.Record {
	var out []apiv2.Record
	for _, rec := range p.s.reportRecords() {
		r := toRecord(rec)
		// BUG-006: registry.Record has no "id" field, so the Reports screen's
		// Report column was blank. Map the stable UUID and the common v2
		// projections (risk/time/case) explicitly.
		r["id"] = rec.UUID
		r["case_id"] = rec.ScanID
		r["domain"] = defang.Domain(rec.Domain)
		r["target"] = defang.Domain(rec.Target)
		r["risk"] = rec.RiskScore
		r["level"] = rec.Level
		r["time"] = rec.Timestamp
		out = append(out, r)
	}
	return out
}

func (p v2Provider) evidence() []apiv2.Record {
	var out []apiv2.Record
	for _, b := range p.s.allScans() {
		for _, e := range b.Snap.Evidence {
			r := toRecord(e)
			r["case_id"] = b.Domain
			r["id"] = e.ID
			r["time"] = e.FetchedAt.UTC().Format("2006-01-02T15:04:05Z")
			r["risk"] = 0
			out = append(out, r)
		}
	}
	return out
}

func (p v2Provider) correlations(kind string) []apiv2.Record {
	var out []apiv2.Record
	for _, b := range p.s.allScans() {
		for _, c := range b.Snap.Correlations {
			r := toRecord(c)
			r["case_id"] = b.Domain
			r["risk"] = severityRank(c.Severity)
			r["time"] = b.Entry.Time.UTC().Format("2006-01-02T15:04:05Z")
			if kind == "story" {
				r["id"] = c.ID + "-story"
				r["narrative"] = defang.Text(c.Narrative)
			} else {
				r["id"] = c.ID
			}
			out = append(out, r)
		}
	}
	return out
}

func (p v2Provider) mitre() []apiv2.Record {
	seen := map[string]bool{}
	var out []apiv2.Record
	for _, b := range p.s.allScans() {
		for _, f := range b.Snap.Findings {
			for _, ref := range correlate.CategoryRefs(f.Category) {
				key := ref.Framework + "|" + ref.ID
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, apiv2.Record{
					"id": ref.ID, "framework": ref.Framework, "name": ref.Name,
					"category": f.Category, "risk": severityRank(f.Severity),
					"case_id": b.Entry.ID,
				})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i]["id"].(string) < out[j]["id"].(string)
	})
	return out
}

type emailResults struct {
	Emails    []map[string]any `json:"emails"`
	Campaigns []map[string]any `json:"campaigns"`
}

func (p v2Provider) emailRuns() (emailResults, error) {
	var all emailResults
	des, _ := os.ReadDir(p.s.emailRoot())
	for _, de := range des {
		if !de.IsDir() || !runNameRe.MatchString(de.Name()) {
			continue
		}
		var rs struct {
			Emails []map[string]any `json:"emails"`
		}
		if b, err := os.ReadFile(filepath.Join(p.s.emailRoot(), de.Name(), "results.json")); err == nil {
			if err := json.Unmarshal(b, &rs); err != nil {
				return all, fmt.Errorf("corrupt results.json in run %s: %w", de.Name(), err)
			}
		}
		for _, e := range rs.Emails {
			e["run"] = de.Name()
			all.Emails = append(all.Emails, e)
		}
		var cs struct {
			Campaigns []map[string]any `json:"campaigns"`
		}
		if b, err := os.ReadFile(filepath.Join(p.s.emailRoot(), de.Name(), "campaigns.json")); err == nil {
			if err := json.Unmarshal(b, &cs); err != nil {
				return all, fmt.Errorf("corrupt campaigns.json in run %s: %w", de.Name(), err)
			}
		}
		all.Campaigns = append(all.Campaigns, cs.Campaigns...)
	}
	return all, nil
}

func (p v2Provider) emails(name string) ([]apiv2.Record, error) {
	runs, err := p.emailRuns()
	if err != nil {
		return nil, err
	}
	var out []apiv2.Record
	switch name {
	case "emails":
		for _, e := range runs.Emails {
			out = append(out, apiv2.Record{
				"id": valueString(e, "id"), "case_id": valueString(e, "run"),
				"risk": valueNumber(e, "score"), "time": valueString(e, "analyzed_at"),
				"subject": valueString(e, "subject"), "verdict": valueString(e, "verdict"),
			})
		}
	case "authentication":
		for _, e := range runs.Emails {
			auth, _ := e["auth"].(map[string]any)
			out = append(out, apiv2.Record{
				"id": valueString(e, "id") + "-auth", "case_id": valueString(e, "run"),
				"risk": valueNumber(e, "score"), "time": valueString(e, "analyzed_at"),
				"spf": valueString(auth, "spf"), "dkim": valueString(auth, "dkim"), "dmarc": valueString(auth, "dmarc"),
			})
		}
	case "iocs":
		for _, e := range runs.Emails {
			inds, _ := e["indicators"].([]any)
			for i, raw := range inds {
				ind, _ := raw.(map[string]any)
				out = append(out, apiv2.Record{
					"id": valueString(e, "id") + "-ioc-" + itoaV2(i), "case_id": valueString(e, "run"),
					"type": valueString(ind, "type"), "value": valueString(ind, "value"),
					"hash": valueString(ind, "hash"), "risk": 0,
				})
			}
		}
	case "campaigns":
		for _, c := range runs.Campaigns {
			out = append(out, apiv2.Record{
				"id": valueString(c, "id"), "name": valueString(c, "name"),
				"risk": valueNumber(c, "max_score"), "size": valueNumber(c, "size"),
				"time": valueString(c, "first_date"),
			})
		}
	}
	return out, nil
}

func valueString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok && v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func valueNumber(m map[string]any, key string) float64 {
	if m == nil {
		return 0
	}
	if v, ok := m[key]; ok {
		switch n := v.(type) {
		case float64:
			return n
		case int:
			return float64(n)
		}
	}
	return 0
}

func severityRank(s string) float64 {
	switch s {
	case "critical":
		return 90
	case "high":
		return 75
	case "medium":
		return 50
	case "low":
		return 25
	}
	return 0
}

func itoaV2(v int) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
