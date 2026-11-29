package mitre

// TacticSummary is one row of the tactic overview.
type TacticSummary struct {
	Tactic       string   `json:"tactic"`
	Techniques   []string `json:"techniques"`
	FindingCount int      `json:"finding_count"`
	Confidence   string   `json:"confidence"`
}

// BuildTactics aggregates technique mappings by tactic in catalog order.
func BuildTactics(maps []Mapping) []TacticSummary {
	byTactic := map[string]*TacticSummary{}
	for _, m := range maps {
		t := byTactic[m.Tactic]
		if t == nil {
			t = &TacticSummary{Tactic: m.Tactic, Confidence: "low"}
			byTactic[m.Tactic] = t
		}
		t.FindingCount += m.FindingCount
		found := false
		for _, id := range t.Techniques {
			if id == m.TechniqueID {
				found = true
			}
		}
		if !found {
			t.Techniques = append(t.Techniques, m.TechniqueID)
		}
		if m.Confidence == "high" {
			t.Confidence = "high"
		} else if m.Confidence == "medium" && t.Confidence != "high" {
			t.Confidence = "medium"
		}
	}
	var out []TacticSummary
	for _, name := range Tactics() {
		if t := byTactic[name]; t != nil {
			out = append(out, *t)
		}
	}
	return out
}
