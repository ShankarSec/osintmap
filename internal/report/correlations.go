package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"osintmap/internal/correlate"
	"osintmap/internal/defang"
	"osintmap/internal/model"
)

// basisLabel renders a correlation basis entry for humans. Look-alike domains
// are defanged like everywhere else in human-readable output.
func basisLabel(b string) string {
	if d, ok := strings.CutPrefix(b, "lookalike:"); ok {
		return "look-alike " + defang.Domain(d)
	}
	return strings.ReplaceAll(b, "|", " | ")
}

func refText(r model.FrameworkRef) string { return r.Framework + " " + r.ID + " (" + r.Name + ")" }

const frameworkNote = "Framework references are indicative pointers to public frameworks, not a compliance or audit result."

func writeCorrelationsTXT(w io.Writer, s *model.Snapshot) {
	if len(s.Correlations) == 0 {
		return
	}
	rule(w, fmt.Sprintf("CORRELATED RISKS (%d)", len(s.Correlations)))
	fmt.Fprintln(w, "  Cross-module narratives. They do not change the risk score. Confidence = how well the observed facts support the story.")
	for _, c := range s.Correlations {
		fmt.Fprintf(w, "\n  %s [%s, confidence %s] %s\n", c.ID, strings.ToUpper(c.Severity), c.Confidence, c.Title)
		fmt.Fprintf(w, "      %s\n", wrap(c.Narrative, 88, "      "))
		for _, b := range c.Basis {
			fmt.Fprintf(w, "      based on: %s\n", basisLabel(b))
		}
		for _, cv := range c.Caveats {
			fmt.Fprintf(w, "      caveat: %s\n", wrap(cv, 88, "              "))
		}
		if len(c.Evidence) > 0 {
			fmt.Fprintf(w, "      evidence: %s\n", strings.Join(c.Evidence, " "))
		}
		var refs []string
		for _, r := range c.Frameworks {
			refs = append(refs, r.ID)
		}
		if len(refs) > 0 {
			fmt.Fprintf(w, "      frameworks: %s\n", strings.Join(refs, ", "))
		}
	}
}

type corrView struct {
	ID, Severity, Confidence, Title, Narrative string
	Basis, Caveats, Evidence, Refs             []string
}

func corrViews(s *model.Snapshot) []corrView {
	var out []corrView
	for _, c := range s.Correlations {
		v := corrView{ID: c.ID, Severity: c.Severity, Confidence: c.Confidence, Title: c.Title,
			Narrative: c.Narrative, Caveats: c.Caveats, Evidence: c.Evidence}
		for _, b := range c.Basis {
			v.Basis = append(v.Basis, basisLabel(b))
		}
		for _, r := range c.Frameworks {
			v.Refs = append(v.Refs, refText(r))
		}
		out = append(out, v)
	}
	return out
}

// writeFrameworkTXT prints the indicative framework mapping. It is independent
// of correlations: findings alone already map to frameworks.
func writeFrameworkTXT(w io.Writer, s *model.Snapshot) {
	rows := correlate.FrameworkSummary(s)
	if len(rows) == 0 {
		return
	}
	rule(w, "FRAMEWORK MAPPING")
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  FRAMEWORK\tREFS\tFINDINGS MAPPED")
	for _, r := range rows {
		fmt.Fprintf(tw, "  %s\t%s\t%d\n", r.Framework, strings.Join(r.Refs, ", "), r.Findings)
	}
	tw.Flush()
	fmt.Fprintf(w, "\n  %s\n", frameworkNote)
}
