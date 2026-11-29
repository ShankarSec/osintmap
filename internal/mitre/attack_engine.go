package mitre

import (
	"sort"
	"strings"

	"osintmap/internal/scoring"
)

// Engine emits ATT&CK mappings through the shared scoring framework.
type Engine struct {
	Catalog []Technique
}

func (e Engine) catalog() []Technique {
	if len(e.Catalog) > 0 {
		return e.Catalog
	}
	return Catalog
}

// CampaignRef is a campaign whose findings should be mapped separately.
type CampaignRef struct {
	ID       string
	Name     string
	Findings []Finding
}

// Input is everything the ATT&CK engine needs.
type Input struct {
	Findings        []Finding
	Campaigns       []CampaignRef
	InvestigationID string
}

// HeatmapRow is one heatmap cell (tactic × technique with a finding count).
type HeatmapRow struct {
	Tactic      string `json:"tactic"`
	TechniqueID string `json:"technique_id"`
	Technique   string `json:"technique"`
	Count       int    `json:"count"`
	Confidence  string `json:"confidence"`
}

// Coverage summarises how much of the curated catalogue was observed.
type Coverage struct {
	TotalTechniques  int     `json:"total_techniques"`
	MappedTechniques int     `json:"mapped_techniques"`
	TotalTactics     int     `json:"total_tactics"`
	MappedTactics    int     `json:"mapped_tactics"`
	Percent          float64 `json:"percent"`
}

// Report is the complete ATT&CK output package.
type Report struct {
	Mappings             []Mapping               `json:"mappings"`
	Heatmap              []HeatmapRow            `json:"heatmap"`
	Techniques           []TechniqueSummary      `json:"techniques"`
	Tactics              []TacticSummary         `json:"tactics"`
	SubTechniques        []SubTechniqueSummary   `json:"subtechniques"`
	Coverage             Coverage                `json:"coverage"`
	CampaignMapping      []Mapping               `json:"campaign_mapping"`
	InvestigationMapping []Mapping               `json:"investigation_mapping"`
	Assessment           *scoring.RiskAssessment `json:"assessment,omitempty"`
}

// Build maps findings, campaigns and an investigation to ATT&CK techniques.
func (e Engine) Build(in Input) Report {
	var mappings []Mapping
	for _, f := range in.Findings {
		mappings = append(mappings, MapFinding(f)...)
	}
	mappings = mergeMappings(mappings)

	var campaigns []Mapping
	for _, c := range in.Campaigns {
		var cm []Mapping
		for _, f := range c.Findings {
			for _, m := range MapFinding(f) {
				m.Scope = c.ID
				m.Reason = "campaign " + c.Name + ": " + m.Reason
				cm = append(cm, m)
			}
		}
		campaigns = append(campaigns, mergeMappings(cm)...)
	}
	var investigation []Mapping
	if in.InvestigationID != "" {
		for _, m := range mappings {
			copy := m
			copy.Scope = in.InvestigationID
			investigation = append(investigation, copy)
		}
	}

	report := Report{
		Mappings:             mappings,
		Heatmap:              buildHeatmap(mappings),
		Techniques:           BuildTechniques(mappings),
		Tactics:              BuildTactics(mappings),
		SubTechniques:        BuildSubtechniques(mappings),
		Coverage:             buildCoverage(e.catalog(), mappings),
		CampaignMapping:      campaigns,
		InvestigationMapping: investigation,
		Assessment:           assess(mappings),
	}
	return report
}

func mergeMappings(in []Mapping) []Mapping {
	index := map[string]int{}
	var out []Mapping
	for _, m := range in {
		key := m.TechniqueID + "|" + m.SubTechnique + "|" + m.Scope
		if i, ok := index[key]; ok {
			out[i].FindingCount += m.FindingCount
			out[i].Evidence = scoring.MergeEvidence(out[i].Evidence, m.Evidence)
			continue
		}
		index[key] = len(out)
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Tactic != out[j].Tactic {
			return out[i].Tactic < out[j].Tactic
		}
		if out[i].TechniqueID != out[j].TechniqueID {
			return out[i].TechniqueID < out[j].TechniqueID
		}
		return out[i].SubTechnique < out[j].SubTechnique
	})
	return out
}

func buildHeatmap(maps []Mapping) []HeatmapRow {
	index := map[string]*HeatmapRow{}
	for _, m := range maps {
		key := m.Tactic + "|" + m.TechniqueID
		row := index[key]
		if row == nil {
			row = &HeatmapRow{Tactic: m.Tactic, TechniqueID: m.TechniqueID, Technique: m.Technique, Confidence: m.Confidence}
			index[key] = row
		}
		row.Count += m.FindingCount
		if m.Confidence == "high" || (m.Confidence == "medium" && row.Confidence == "low") {
			row.Confidence = m.Confidence
		}
	}
	keys := make([]string, 0, len(index))
	for k := range index {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]HeatmapRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, *index[k])
	}
	return out
}

func buildCoverage(catalog []Technique, maps []Mapping) Coverage {
	mappedTech := map[string]bool{}
	mappedTactic := map[string]bool{}
	for _, m := range maps {
		mappedTech[m.TechniqueID] = true
		mappedTactic[m.Tactic] = true
	}
	allTactics := map[string]bool{}
	for _, t := range catalog {
		allTactics[t.Tactic] = true
	}
	c := Coverage{
		TotalTechniques: len(catalog), MappedTechniques: len(mappedTech),
		TotalTactics: len(allTactics), MappedTactics: len(mappedTactic),
	}
	if c.TotalTechniques > 0 {
		c.Percent = float64(c.MappedTechniques) / float64(c.TotalTechniques) * 100
	}
	return c
}

func assess(maps []Mapping) *scoring.RiskAssessment {
	e := scoring.NewEngine(scoring.EngineConfig{
		Name: "mitre-mapping", Order: []string{"MITRE"},
		Caps: map[string]int{"MITRE": 30}, MaxScore: 100,
		Sort: scoring.SortPoints,
	})
	for _, m := range maps {
		points, conf := 1, scoring.ConfidenceLow
		switch m.Confidence {
		case "high":
			points, conf = 4, scoring.ConfidenceHigh
		case "medium":
			points, conf = 2, scoring.ConfidenceMedium
		}
		e.Add(scoring.RiskFactor{
			Code:     "MITRE-" + strings.ReplaceAll(m.TechniqueID, ".", "-"),
			Category: "MITRE", RawPoints: points, Points: points,
			Severity: scoring.SeverityLow, Confidence: conf,
			Text:        m.TechniqueID + " " + m.Technique,
			Explanation: m.Reason + " (tactic " + m.Tactic + ")",
			Evidence:    m.Evidence,
		})
	}
	a := e.Assessment()
	a.Subject = scoring.Subject{Kind: "mitre", ID: "attack-mapping"}
	a.Explanation = scoring.BuildExplanation(a)
	return &a
}
