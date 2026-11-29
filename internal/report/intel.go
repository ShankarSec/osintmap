package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"

	"osintmap/internal/evidence"
	"osintmap/internal/fsutil"
	"osintmap/internal/priority"
	"osintmap/internal/sources"
)

// The fields below are optional. Existing callers leave them nil and keep the
// exact pre-Phase-5 report behaviour and file set.
func (d *Data) HasIntel() bool {
	return len(d.Provenance) > 0 || d.Coverage != nil || len(d.Reliability) > 0 ||
		len(d.Disagreements) > 0 || len(d.Priorities) > 0 || len(d.Recommendations) > 0 ||
		d.Investigation != nil || d.ReproManifest != nil || d.CaseReport != nil
}

// writeIntelJSON writes machine-readable artefacts for every supplied section.
func writeIntelJSON(dir string, d *Data) error {
	write := func(name string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, name), append(b, '\n'), fsutil.FileMode)
	}
	if len(d.Provenance) > 0 {
		if err := write("provenance.json", d.Provenance); err != nil {
			return err
		}
	}
	if d.Investigation != nil {
		if err := write("investigation.json", d.Investigation); err != nil {
			return err
		}
	}
	if len(d.Reliability) > 0 || len(d.Disagreements) > 0 {
		if err := write("source-reliability.json", struct {
			Reliability   []sources.Reliability  `json:"reliability,omitempty"`
			Disagreements []sources.Disagreement `json:"disagreements,omitempty"`
		}{d.Reliability, d.Disagreements}); err != nil {
			return err
		}
	}
	if len(d.Priorities) > 0 || len(d.Recommendations) > 0 {
		if err := write("priorities.json", struct {
			Scores          []priority.Score                   `json:"scores,omitempty"`
			Recommendations []priority.AnnotatedRecommendation `json:"recommendations,omitempty"`
		}{d.Priorities, d.Recommendations}); err != nil {
			return err
		}
	}
	if d.Coverage != nil {
		if err := write("coverage.json", d.Coverage); err != nil {
			return err
		}
	}
	if d.ReproManifest != nil {
		if err := write("repro-manifest.json", d.ReproManifest); err != nil {
			return err
		}
	}
	if d.CaseReport != nil {
		if err := write("case-report.json", d.CaseReport); err != nil {
			return err
		}
	}
	return nil
}

func short(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// renderIntelTXT adds only the provenance and reproducibility details that are
// not already present in the main report sections. The former Phase 5-11
// appendix duplicated source reliability, priorities, recommendations and
// coverage; those now appear once in the structured report body.
func renderIntelTXT(w io.Writer, d *Data) {
	if !d.HasIntel() {
		return
	}
	if len(d.Provenance) > 0 {
		fmt.Fprintf(w, "\nEVIDENCE PROVENANCE DETAIL (%d records)\n", len(d.Provenance))
		fmt.Fprintln(w, evidence.Summarize(d.Provenance))
		lin := evidence.BuildLineage(d.Provenance)
		fmt.Fprintf(w, "  lineage roots=%d edges=%d cycles=%d missing_parents=%d\n",
			len(lin.Roots), len(lin.Edges), len(lin.Cycles), len(lin.MissingParents))
	}
	if d.ReproManifest != nil {
		fmt.Fprintf(w, "\nREPRODUCIBILITY MANIFEST\n")
		fmt.Fprintf(w, "  tool=%s target=%s analysis=%s scoring=%s report=%s\n",
			d.ReproManifest.ToolVersion, d.ReproManifest.Target, d.ReproManifest.AnalysisVersion,
			d.ReproManifest.ScoringVersion, d.ReproManifest.ReportVersion)
		fmt.Fprintf(w, "  evidence references=%d integrity=%s\n",
			len(d.ReproManifest.EvidenceRefs), short(d.ReproManifest.IntegrityHash, 16))
	}
	if d.CaseReport != nil {
		fmt.Fprintln(w, "\nCASE CONTEXT")
		fmt.Fprintf(w, "  case=%s status=%s\n", d.CaseReport.Case.ID, d.CaseReport.Case.Status)
	}
}

// renderIntelHTML is intentionally empty: the redesigned HTML report renders
// provenance, paths, reliability, conflicts, priorities, coverage and
// reproducibility as first-class sections. The structured JSON artefacts still
// contain the complete machine-readable data.
func renderIntelHTML(d *Data) template.HTML { return "" }
