package mitre

// TechniqueSummary is one row of the technique overview.
type TechniqueSummary struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Tactic        string   `json:"tactic"`
	Count         int      `json:"count"`
	Confidence    string   `json:"confidence"`
	Reasons       []string `json:"reasons,omitempty"`
	SubTechniques []string `json:"subtechniques,omitempty"`
}

// BuildTechniques aggregates mappings by parent technique.
func BuildTechniques(maps []Mapping) []TechniqueSummary {
	byID := map[string]*TechniqueSummary{}
	for _, m := range maps {
		t := byID[m.TechniqueID]
		if t == nil {
			t = &TechniqueSummary{ID: m.TechniqueID, Name: m.Technique, Tactic: m.Tactic, Confidence: "low"}
			byID[m.TechniqueID] = t
		}
		t.Count += m.FindingCount
		seen := false
		for _, r := range t.Reasons {
			if r == m.Reason {
				seen = true
			}
		}
		if !seen {
			t.Reasons = append(t.Reasons, m.Reason)
		}
		if m.SubTechnique != "" {
			found := false
			for _, s := range t.SubTechniques {
				if s == m.SubTechnique {
					found = true
				}
			}
			if !found {
				t.SubTechniques = append(t.SubTechniques, m.SubTechnique)
			}
		}
		if m.Confidence == "high" || (m.Confidence == "medium" && t.Confidence == "low") {
			t.Confidence = m.Confidence
		}
	}
	var out []TechniqueSummary
	for _, c := range Catalog {
		if t := byID[c.ID]; t != nil {
			out = append(out, *t)
		}
	}
	return out
}
