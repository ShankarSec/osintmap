package mitre

// SubTechniqueSummary is one observed sub-technique row.
type SubTechniqueSummary struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Parent     string `json:"parent"`
	Tactic     string `json:"tactic"`
	Count      int    `json:"count"`
	Confidence string `json:"confidence"`
}

// BuildSubtechniques aggregates mappings whose SubTechnique field is set.
func BuildSubtechniques(maps []Mapping) []SubTechniqueSummary {
	byID := map[string]*SubTechniqueSummary{}
	for _, m := range maps {
		if m.SubTechnique == "" {
			continue
		}
		s := byID[m.SubTechnique]
		if s == nil {
			name := m.SubTechnique
			for _, c := range Catalog {
				for _, sub := range c.Subtechs {
					if sub.ID == m.SubTechnique {
						name = sub.Name
					}
				}
			}
			s = &SubTechniqueSummary{ID: m.SubTechnique, Name: name, Parent: m.TechniqueID, Tactic: m.Tactic, Confidence: m.Confidence}
			byID[m.SubTechnique] = s
		}
		s.Count += m.FindingCount
		if m.Confidence == "high" || (m.Confidence == "medium" && s.Confidence == "low") {
			s.Confidence = m.Confidence
		}
	}
	keys := make([]string, 0, len(byID))
	for k := range byID {
		keys = append(keys, k)
	}
	sortStrings(keys)
	out := make([]SubTechniqueSummary, 0, len(keys))
	for _, k := range keys {
		out = append(out, *byID[k])
	}
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
