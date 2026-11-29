package reporting

import "encoding/json"

// RenderJSON emits defanged derived sections and counts. Raw caller input is
// intentionally not serialised because it may contain untrusted values.
func RenderJSON(in Input, typ Type) ([]byte, error) {
	out := struct {
		ReportType    string    `json:"report_type"`
		Title         string    `json:"title"`
		CaseID        string    `json:"case_id,omitempty"`
		Generated     string    `json:"generated,omitempty"`
		Sections      []section `json:"sections"`
		FindingCount  int       `json:"finding_count"`
		EvidenceCount int       `json:"evidence_count"`
		IOCCount      int       `json:"ioc_count"`
	}{
		ReportType:    string(typ),
		Title:         reportTitle(in, typ),
		CaseID:        in.CaseID,
		Sections:      buildSections(in, typ),
		FindingCount:  len(in.Findings),
		EvidenceCount: len(in.Evidence),
		IOCCount:      len(in.IOCs),
	}
	if !in.Generated.IsZero() {
		out.Generated = in.Generated.UTC().Format("2006-01-02T15:04:05Z")
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
