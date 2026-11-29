package reporting

import (
	"osintmap/internal/pdf"
)

// RenderPDF reuses the existing dependency-free PDF writer. It never changes
// the legacy report.PDF renderer.
func RenderPDF(in Input, typ Type) []byte {
	d := pdf.New(reportTitle(in, typ), "OSINTMAP 2.0 - "+string(typ))
	meta := [][2]string{}
	if in.CaseID != "" {
		meta = append(meta, [2]string{"Case", in.CaseID})
	}
	if !in.Generated.IsZero() {
		meta = append(meta, [2]string{"Generated", in.Generated.UTC().Format("2006-01-02T15:04:05Z")})
	}
	if in.Assessment != nil {
		meta = append(meta, [2]string{"Risk", string(in.Assessment.Severity)}, [2]string{"Confidence", string(in.Assessment.Confidence)})
	}
	d.Cover(reportTitle(in, typ), "Investigation report", meta)
	for _, s := range buildSections(in, typ) {
		d.Section(s.Title)
		for _, line := range s.Lines {
			d.Para(line)
		}
	}
	return d.Bytes()
}
