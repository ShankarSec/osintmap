package report

import "osintmap/internal/presentation"

// View converts the existing report data into the shared presentation model.
// It is the only place where report.Data is mapped to view data, so TXT, HTML
// and PDF cannot drift into inconsistent statistics.
func (d *Data) View() presentation.Summary {
	if d == nil {
		return presentation.Build(nil, presentation.Input{})
	}
	return presentation.Build(d.Snapshot, presentation.Input{
		Generated:       d.Generated,
		ReportID:        d.FolderName(),
		Kind:            d.Kind,
		Folder:          d.FolderName(), // never expose an absolute path
		Provenance:      d.Provenance,
		Investigation:   d.Investigation,
		Reliability:     d.Reliability,
		Disagreements:   d.Disagreements,
		Priorities:      d.Priorities,
		Recommendations: d.Recommendations,
		Coverage:        d.Coverage,
		Repro:           d.ReproManifest,
		Case:            d.CaseReport,
	})
}
