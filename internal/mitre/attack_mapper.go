package mitre

import (
	"strings"

	"osintmap/internal/scoring"
)

// Finding is the minimal detection view required for ATT&CK mapping.
type Finding struct {
	Group      string
	RuleID     string
	Category   string
	Text       string
	Confidence string
	Evidence   []string
	Source     string
}

// Mapping is one technique observation with its confidence, reason and
// evidence. Tactic and SubTechnique are filled from the curated catalogue.
type Mapping struct {
	TechniqueID  string             `json:"technique_id"`
	Technique    string             `json:"technique"`
	Tactic       string             `json:"tactic"`
	SubTechnique string             `json:"subtechnique,omitempty"`
	Confidence   string             `json:"confidence"`
	Reason       string             `json:"reason"`
	Evidence     []scoring.Evidence `json:"evidence,omitempty"`
	FindingCount int                `json:"finding_count"`
	Scope        string             `json:"scope,omitempty"` // investigation or campaign ID
}

// MapFinding maps one finding to zero or more technique observations. A single
// finding can legitimately support more than one technique (for example a
// macro attachment supports both spearphishing and user execution).
func MapFinding(f Finding) []Mapping {
	var specs []struct {
		id     string
		reason string
	}
	add := func(id, reason string) {
		specs = append(specs, struct{ id, reason string }{id, reason})
	}
	rule := strings.ToUpper(f.RuleID)
	text := strings.ToLower(f.Text)
	switch f.Group {
	case "authentication":
		add("T1566", "sender authentication did not validate, consistent with a phishing attempt")
		if strings.Contains(rule, "DMARC") || strings.Contains(text, "identity") {
			add("T1656", "the From identity was not authenticated")
		}
	case "identity":
		add("T1656", "the claimed identity was inconsistent with observed headers")
		if strings.Contains(text, "look-alike") || strings.Contains(text, "brand") {
			add("T1583.001", "a look-alike domain was registered or acquired")
		}
	case "url":
		add("T1566.002", "a suspicious link was observed in the message")
	case "attachment":
		add("T1566.001", "a suspicious attachment was observed in the message")
		if strings.Contains(text, "macro") || strings.Contains(text, "executable") || strings.Contains(text, "script") {
			add("T1204", "the attachment relies on user execution to activate")
		}
	case "ioc":
		add("T1590.002", "an IOC was extracted from DNS or domain infrastructure")
		if strings.Contains(text, "username") || strings.Contains(text, "account") {
			add("T1087", "an account identifier was exposed")
		}
	case "campaign":
		add("T1583.001", "campaign infrastructure was clustered from shared indicators")
	case "story":
		add("T1566", "the investigation narrative describes a phishing pattern")
	case "evidence":
		add("T1590", "preserved evidence records reconnaissance-observable infrastructure")
	}
	if len(specs) == 0 {
		// Category fallback keeps mapping coverage complete without inventing
		// a technique: authentication-related categories map to phishing.
		switch strings.ToLower(f.Category) {
		case "authentication", "auth":
			add("T1566", "authentication category finding")
		case "url", "links":
			add("T1566.002", "link category finding")
		case "attachment":
			add("T1566.001", "attachment category finding")
		}
	}
	if len(specs) == 0 {
		return nil
	}
	conf := "medium"
	switch strings.ToLower(f.Confidence) {
	case "high":
		conf = "high"
	case "low":
		conf = "low"
	}
	var out []Mapping
	seen := map[string]bool{}
	for _, s := range specs {
		parent := Resolve(s.id)
		if parent == "" {
			continue
		}
		sub := ""
		if parent != s.id {
			sub = s.id
		}
		key := parent + "|" + sub
		if seen[key] {
			continue
		}
		seen[key] = true
		var ev []scoring.Evidence
		for _, v := range f.Evidence {
			ev = append(ev, scoring.NewEvidence("mapping", f.Source, v))
		}
		out = append(out, Mapping{
			TechniqueID: parent, Technique: byID[parent].Name, Tactic: byID[parent].Tactic,
			SubTechnique: sub, Confidence: conf, Reason: s.reason,
			Evidence: ev, FindingCount: 1,
		})
	}
	return out
}
