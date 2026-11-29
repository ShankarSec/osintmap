package report

import (
	"fmt"
	"strings"

	"osintmap/internal/correlate"
	"osintmap/internal/model"
	"osintmap/internal/pdf"
	"osintmap/internal/presentation"
	"osintmap/internal/score"
)

func pdfColor(i int) pdf.RGB {
	switch i % 5 {
	case 0:
		return pdf.Blue
	case 1:
		return pdf.Green
	case 2:
		return pdf.Amber
	case 3:
		return pdf.Slate
	default:
		return pdf.Navy
	}
}

func toBuckets(in []presentation.Bucket) []pdf.BarItem {
	out := make([]pdf.BarItem, 0, len(in))
	for i, b := range in {
		out = append(out, pdf.BarItem{Label: b.Label, Value: b.Value, Color: pdfColor(i)})
	}
	return out
}

// RenderPDF builds the professional PDF edition of a report. All displayed
// values come from the shared presentation view; no new investigation logic is
// performed here.
func RenderPDF(d *Data) []byte {
	view := d.View()
	doc := pdf.New("OSINTMap — "+d.Domain, "OSINTMap · "+d.Domain+" · evidence-first report")
	doc.Cover("Security Investigation Report",
		"Target "+view.Meta.Target+" · "+view.Meta.Type+" · generated "+view.Meta.Generated,
		[][2]string{
			{"Report ID", view.Meta.ReportID},
			{"Investigation ID", view.Meta.InvestigationID},
			{"Status", view.Meta.Status},
			{"OSINTMap version", view.Meta.ToolVersion},
			{"Collection window", view.Meta.CollectedFrom + " → " + view.Meta.CollectedTo},
			{"Verify", `osintmap verify "` + d.FolderName() + `"`},
		})

	// 1 — executive summary
	doc.Section("Executive summary")
	doc.Para(view.Executive.Narrative)
	doc.KV("Target", view.Meta.Target)
	doc.KV("Investigation ID", view.Meta.InvestigationID)
	doc.KV("Status", view.Meta.Status)
	doc.KV("Investigation type", view.Meta.Type)
	doc.KV("Generated", view.Meta.Generated)
	doc.KV("Total evidence", fmt.Sprint(view.Executive.TotalEvidence))
	doc.KV("Unique entities", fmt.Sprint(view.Executive.UniqueEntities))
	doc.KV("Sources used", fmt.Sprint(view.Executive.SourcesUsed))
	doc.KV("Records with complete SHA-256", fmt.Sprint(view.Executive.Verified))
	doc.KV("Records without complete fields", fmt.Sprint(view.Executive.Unverified))
	doc.KV("Conflicting records", fmt.Sprint(view.Executive.Conflicting))
	doc.KV("Evidence integrity", view.Executive.IntegrityStatus)
	doc.Callout("Interpretation", "Observed, source-reported and heuristic information are distinguished throughout this report. A finding is not proof of malicious activity; uncollected data is never a negative result.")

	// 2 — metrics and honest charts
	doc.Section("Investigation metrics")
	var mr [][]string
	for _, m := range view.Metrics {
		mr = append(mr, []string{m.Label, m.Value, m.Detail})
	}
	doc.Table([]pdf.Col{{Title: "Metric", Weight: 3}, {Title: "Value", Weight: 2}, {Title: "Detail", Weight: 7}}, mr)

	doc.BarChart("Intelligence distribution", toBuckets(view.Distribution))
	doc.BarChart("Evidence status", toBuckets(view.EvidenceStatus))
	doc.BarChart("Finding confidence (heuristic label)", toBuckets(view.Confidence))
	doc.Callout("Chart note", "Bars use only counts derived from this investigation. Confidence labels are heuristic assessments and are not measures of certainty.")

	if s := d.Snapshot; s != nil {
		r := s.Risk
		if r == nil {
			r = score.Compute(s)
		}
		sm := Summarize(s)
		doc.ScoreBox("Domain risk score", r.Overall, view.RiskLevel)
		doc.KV("Findings", fmt.Sprintf("%d high, %d medium, %d low, %d info", sm.High, sm.Medium, sm.Low, sm.Info))
		doc.KV("Top risks", topRisks(s, 3))
		doc.KV("Recommended action", recommendedAction(sm))
		doc.KV("Sources", fmt.Sprintf("%d queried, %d failed, %d partial (confidence: %s)", sm.Sources, sm.SourcesFailed, sm.SourcesPartial, sm.CollectionConfidence))
		for _, e := range r.Explanation {
			doc.Para(e)
		}

		// 3 — key findings
		doc.Section(fmt.Sprintf("Key findings (%d)", len(s.Findings)))
		if len(s.Findings) == 0 {
			doc.Para("Not available in this investigation.")
		}
		var fr [][]string
		for _, f := range s.Findings {
			txt := f.Title
			if f.Confidence != "" {
				txt += " [confidence: " + f.Confidence + "]"
			}
			if f.Detail != "" {
				txt += " - " + f.Detail
			}
			if f.Recommendation != "" {
				txt += " Fix: " + f.Recommendation
			}
			fr = append(fr, []string{f.ID, pdf.Cell(f.Severity, strings.ToUpper(f.Severity)), f.Asset, txt, strings.Join(f.Evidence, " ")})
		}
		if len(fr) > 0 {
			doc.Table([]pdf.Col{{Title: "ID", Weight: 1.2, Mono: true}, {Title: "Severity", Weight: 1.6}, {Title: "Asset", Weight: 3, Mono: true},
				{Title: "Finding / fix", Weight: 8}, {Title: "Evidence", Weight: 2, Mono: true}}, fr)
		}

		if rows := riskRows(r); len(rows) > 0 {
			doc.Section("Risk by asset (why each score)")
			var tr [][]string
			for _, row := range rows {
				tr = append(tr, []string{row.Asset, pdf.Cell(row.Level, fmt.Sprint(row.Score)), strings.Join(row.Reasons, "\n")})
			}
			doc.Table([]pdf.Col{{Title: "Asset", Weight: 3, Mono: true}, {Title: "Score", Weight: 1}, {Title: "Reasons", Weight: 8}}, tr)
		}

		if len(s.Correlations) > 0 {
			doc.Section(fmt.Sprintf("Correlated risks (%d) - they do not change the score", len(s.Correlations)))
			var cr [][]string
			for _, c := range s.Correlations {
				var basis, refs []string
				for _, b := range c.Basis {
					basis = append(basis, basisLabel(b))
				}
				for _, rr := range c.Frameworks {
					refs = append(refs, rr.ID)
				}
				txt := c.Narrative + " Based on: " + strings.Join(basis, "; ") + ". Caveats: " + strings.Join(c.Caveats, " ")
				if len(refs) > 0 {
					txt += " Frameworks: " + strings.Join(refs, ", ") + " (indicative)."
				}
				cr = append(cr, []string{c.ID, pdf.Cell(c.Severity, strings.ToUpper(c.Severity)), c.Title + " [confidence " + c.Confidence + "]", txt})
			}
			doc.Table([]pdf.Col{{Title: "ID", Weight: 1}, {Title: "Sev", Weight: 1}, {Title: "Risk", Weight: 4}, {Title: "Explanation", Weight: 9}}, cr)
		}

		if frameworkNote != "" {
			doc.Section("Framework mapping")
			doc.Para("Frameworks are indicative navigation aids, not a compliance verdict.")
			var rows [][]string
			for _, f := range correlate.FrameworkSummary(s) {
				rows = append(rows, []string{f.Framework, strings.Join(f.Refs, ", "), fmt.Sprint(f.Findings)})
			}
			if len(rows) > 0 {
				doc.Table([]pdf.Col{{Title: "Framework", Weight: 3}, {Title: "References", Weight: 5}, {Title: "Findings", Weight: 2}}, rows)
			}
		}

		// 4 — entity analysis
		doc.Section("Entity analysis")
		ap := s.Apex
		if ap.RDAP != nil {
			doc.KV("Registrar", ap.RDAP.Registrar)
			doc.KV("Created", fdate(ap.RDAP.Created))
			doc.KV("Expires", fdate(ap.RDAP.Expires))
		} else {
			doc.KV("Registration (RDAP)", "Not available in this investigation.")
		}
		doc.KV("Name servers", strings.Join(ap.NS, ", "))
		doc.KV("Mail servers (MX)", strings.Join(ap.MX, ", "))
		var ar [][]string
		for _, a := range assetRows(s) {
			ar = append(ar, []string{a.Name, a.Status, a.IPs, a.Via})
		}
		if len(ar) > 0 {
			doc.Table([]pdf.Col{{Title: "Host", Weight: 3, Mono: true}, {Title: "Status", Weight: 2}, {Title: "IP addresses", Weight: 4, Mono: true}, {Title: "Via", Weight: 3}}, ar)
		}

		if l := s.Leaks; l != nil {
			doc.Section(fmt.Sprintf("Leaks and exposure (%d matches)", len(l.Matches)))
			var pr [][]string
			for _, p := range l.Providers {
				st := p.Status
				if p.Error != "" {
					st += ": " + p.Error
				}
				pr = append(pr, []string{p.Name, fmt.Sprint(p.Matches), st})
			}
			doc.Table([]pdf.Col{{Title: "Provider", Weight: 2}, {Title: "Matches", Weight: 1}, {Title: "Status", Weight: 8}}, pr)
			var rows [][]string
			for _, m := range leakRows(l) {
				rows = append(rows, []string{pdf.Cell(m.Severity, strings.ToUpper(m.Severity)), m.Provider, m.Asset, m.Subject, m.Title, m.Evidence})
			}
			if len(rows) > 0 {
				doc.Table([]pdf.Col{{Title: "Sev", Weight: 1.3}, {Title: "Provider", Weight: 2}, {Title: "Asset", Weight: 3, Mono: true},
					{Title: "Subject (masked)", Weight: 3, Mono: true}, {Title: "Match", Weight: 5}, {Title: "Evidence", Weight: 2, Mono: true}}, rows)
			}
		}
	}

	if rows := d.lookRows(); len(rows) > 0 {
		doc.Section("Look-alike domains (defanged)")
		var lr [][]string
		for _, row := range rows {
			lr = append(lr, []string{pdf.Cell(row.Level, strings.ToUpper(row.Level)), fmt.Sprint(row.Score), row.Name, row.Technique, row.IPs, row.MX, row.Notes})
		}
		doc.Table([]pdf.Col{{Title: "Level", Weight: 1.3}, {Title: "Score", Weight: 1}, {Title: "Domain", Weight: 3.5, Mono: true}, {Title: "Technique", Weight: 1.8},
			{Title: "IP", Weight: 2.4, Mono: true}, {Title: "MX", Weight: 2.4, Mono: true}, {Title: "Notes", Weight: 4}}, lr)
	}

	// 5 — relationships
	doc.Section("Relationship analysis")
	doc.Callout("Association caveat", "A relationship describes an observed or inferred link. Shared hosting, a shared certificate issuer or a similar domain never proves common ownership.")
	if len(view.Relationships) == 0 {
		doc.Para("Not available in this investigation.")
	} else {
		shown := view.Relationships
		if len(shown) > 100 {
			shown = shown[:100]
			doc.Para(fmt.Sprintf("Showing the first 100 of %d relationships; the complete set is in investigation.json.", len(view.Relationships)))
		}
		var rows [][]string
		for _, r := range shown {
			rows = append(rows, []string{r.ID, r.Source, r.Type, r.Destination, r.Confidence, r.Note})
		}
		doc.Table([]pdf.Col{{Title: "ID", Weight: 1, Mono: true}, {Title: "Source", Weight: 3, Mono: true}, {Title: "Type", Weight: 2},
			{Title: "Destination", Weight: 3, Mono: true}, {Title: "Confidence", Weight: 1.5}, {Title: "Kind", Weight: 1.5}}, rows)
	}

	// 6 — sources and conflicts
	doc.Section("Source reliability")
	doc.Callout("Heuristic scoring", "Reliability is derived from locally recorded collection outcomes. It is not an absolute measurement of truth, and failed sources are reported rather than hidden.")
	var sr [][]string
	for _, s := range view.Sources {
		rel := "not assessed"
		if s.HasReliability {
			rel = fmt.Sprintf("%.2f [%s]", s.Reliability, s.Level)
		}
		sr = append(sr, []string{s.Name, fmt.Sprint(s.Records), s.Status, rel, s.Limitation})
	}
	if len(sr) == 0 {
		doc.Para("Not available in this investigation.")
	} else {
		doc.Table([]pdf.Col{{Title: "Source", Weight: 2, Mono: true}, {Title: "Records", Weight: 1}, {Title: "Status", Weight: 1.5},
			{Title: "Reliability", Weight: 2}, {Title: "Limitations", Weight: 6}}, sr)
	}
	doc.Section("Conflicting intelligence")
	if len(view.Conflicts) == 0 {
		doc.Para("No source disagreements were recorded in this investigation. This is not proof that sources agree.")
	} else {
		for _, c := range view.Conflicts {
			doc.KV(c.ID+" "+c.Field, c.Entity+" ("+c.Sources+")")
			doc.Para(c.Why)
		}
	}

	// 7 — evidence integrity and records
	doc.Section("Evidence integrity")
	doc.Para(view.Executive.IntegrityStatus)
	doc.Callout("Hash semantics", "A SHA-256 hash establishes integrity relative to the hashed bytes. It does not authenticate the original source or prove the truth of a claim.")
	var ev []model.Evidence
	switch {
	case d.Snapshot != nil:
		ev = d.Snapshot.Evidence
	case d.Lookalike != nil:
		ev = d.Lookalike.Evidence
	}
	if len(ev) == 0 {
		doc.Para("Not available in this investigation.")
	} else {
		shown := ev
		if len(shown) > 200 {
			shown = shown[:200]
			doc.Para(fmt.Sprintf("Showing the first 200 of %d evidence records; the complete set is in evidence.json.", len(ev)))
		}
		var er [][]string
		for _, e := range shown {
			h := e.SHA256
			if len(h) > 20 {
				h = h[:20] + "..."
			}
			er = append(er, []string{e.ID, e.Kind, e.Source, e.FetchedAt.UTC().Format("2006-01-02 15:04:05 UTC"), e.Status, h})
		}
		doc.Table([]pdf.Col{{Title: "ID", Weight: 1.2, Mono: true}, {Title: "Kind", Weight: 1.4}, {Title: "Source", Weight: 2.2}, {Title: "Time (UTC)", Weight: 2.6},
			{Title: "Status", Weight: 1.2}, {Title: "SHA-256 (prefix)", Weight: 4.4, Mono: true}}, er)
	}

	// 8 — timeline, priorities, recommendations
	doc.Section("Investigation timeline")
	if len(view.Timeline) == 0 {
		doc.Para("Not available in this investigation.")
	}
	for _, ev := range view.Timeline {
		doc.KV(ev.Time+" · "+ev.Category, ev.Detail)
	}
	doc.Section("Risk and priority assessment")
	if len(view.Priorities) == 0 {
		doc.Para("Not available in this investigation.")
	} else {
		var rows [][]string
		for _, p := range view.Priorities {
			rows = append(rows, []string{p.ID, p.Entity, fmt.Sprintf("%.2f", p.Value), p.Level})
		}
		doc.Table([]pdf.Col{{Title: "ID", Weight: 1.2, Mono: true}, {Title: "Entity", Weight: 4, Mono: true}, {Title: "Score", Weight: 1.5}, {Title: "Level", Weight: 2}}, rows)
	}
	doc.Callout("Priority caveat", "Priority is a relative, explainable ranking of what to investigate next. It is not a verdict about a target and does not establish any finding.")

	doc.Section("Recommendations")
	if len(view.Recommendations) == 0 {
		doc.Para("Not available in this investigation.")
	}
	for _, r := range view.Recommendations {
		doc.KV(r.ID+" "+r.Title, "Passive action: "+r.Action+" [status: "+r.Status+"]")
	}
	doc.Section("Methodology")
	for _, m := range view.Methodology {
		doc.Para("• " + m)
	}
	doc.Section("Limitations")
	for _, l := range view.Limitations {
		doc.Para("• " + l)
	}
	doc.Section("Final assessment")
	doc.Para(view.FinalAssessment)
	doc.Section("Report integrity")
	doc.Para("Every file in this report folder is listed in SHA256SUMS.txt. Verify the folder with the command on the cover page.")
	return doc.Bytes()
}
