package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"osintmap/internal/model"
	"osintmap/internal/presentation"
	"osintmap/internal/textsafe"
)

func rule(w io.Writer, title string) {
	fmt.Fprintf(w, "\n%s\n%s\n", title, strings.Repeat("=", len(title)))
}

func kv(w io.Writer, k, v string) {
	if v != "" {
		fmt.Fprintf(w, "  %-22s %s\n", k+":", v)
	}
}

func wrap(s string, width int, indent string) string {
	words := strings.Fields(s)
	var lines []string
	cur := ""
	for _, w := range words {
		if len(cur)+len(w)+1 > width && cur != "" {
			lines = append(lines, cur)
			cur = w
		} else if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return strings.Join(lines, "\n"+indent)
}

// spfDisplay returns the SPF line value, distinguishing "no record" from
// "lookup failed" so the report never implies absence when the answer is
// actually unknown.
func spfDisplay(ap model.Apex) string {
	if ap.TXTFailed {
		return "UNKNOWN (TXT lookup failed)"
	}
	return joinOr(ap.SPF, " | ", "none")
}

func dmarcDisplay(ap model.Apex) string {
	if ap.DMARCFailed {
		return "UNKNOWN (TXT lookup failed)"
	}
	return joinOr([]string{ap.DMARC}, "", "none")
}

// RenderTXT writes the professional plain-text investigation report.
// Every byte passes through textsafe because reports contain untrusted
// third-party strings and are frequently viewed in a terminal. The finished
// text is additionally stripped of HTML markup: textsafe.Writer only removes
// control runes, while findings, page titles and notes may carry anchor or
// script tags sourced from third-party HTML (BUG-007).
func RenderTXT(out io.Writer, d *Data) error {
	var buf bytes.Buffer
	w := &textsafe.Writer{W: &buf}
	view := d.View()

	// ---- identity banner -------------------------------------------------
	fmt.Fprintf(w, "OSINTMAP REPORT: %s\n", d.Domain)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "OSINTMAP")
	fmt.Fprintln(w, "INTELLIGENCE & EVIDENCE PLATFORM")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "SECURITY INVESTIGATION REPORT")
	fmt.Fprintln(w, strings.Repeat("-", 72))
	fmt.Fprintf(w, "  %-22s %s\n", "Report ID", view.Meta.ReportID)
	fmt.Fprintf(w, "  %-22s %s\n", "Target", view.Meta.Target)
	fmt.Fprintf(w, "  %-22s %s\n", "Investigation ID", view.Meta.InvestigationID)
	fmt.Fprintf(w, "  %-22s %s\n", "Generated", view.Meta.Generated)
	fmt.Fprintf(w, "  %-22s %s\n", "OSINTMap version", view.Meta.ToolVersion)
	fmt.Fprintf(w, "  %-22s %s\n", "Investigation status", view.Meta.Status)
	fmt.Fprintf(w, "  %-22s %s\n", "Investigation type", view.Meta.Type)
	fmt.Fprintf(w, "  %-22s %s\n", "Collection window", view.Meta.CollectedFrom+" -> "+view.Meta.CollectedTo)
	fmt.Fprintln(w, strings.Repeat("-", 72))
	fmt.Fprintln(w, "  Verify: osintmap verify \""+d.FolderName()+"\"")
	fmt.Fprintln(w)

	// ---- 1. executive summary --------------------------------------------
	rule(w, "EXECUTIVE SUMMARY")
	fmt.Fprintln(w, wrap(view.Executive.Narrative, 88, "  "))
	if s := d.Snapshot; s != nil {
		sm := Summarize(s)
		kv(w, "Domain", s.Domain)
		kv(w, "Risk score", riskText(sm))
		kv(w, "Data confidence", sm.CollectionConfidence)
		kv(w, "Source trust", sm.SourceTrust)
		kv(w, "Top risks", topRisks(s, 3))
		kv(w, "Recommended action", recommendedAction(sm))
	}

	// ---- 2. key findings -------------------------------------------------
	rule(w, "KEY FINDINGS")
	if len(view.Findings) == 0 {
		fmt.Fprintln(w, "  "+notAvailable())
	}
	for _, f := range view.Findings {
		fmt.Fprintf(w, "  [%s] %s  %s\n", strings.ToUpper(f.Severity), f.ID, f.Title)
		fmt.Fprintf(w, "      %-12s %s (category: %s)\n", "Asset:", f.Asset, f.Category)
		if f.Confidence != "" {
			fmt.Fprintf(w, "      Confidence: %s\n", strings.ToUpper(f.Confidence))
		}
		if f.Evidence != "" {
			fmt.Fprintf(w, "      %-12s %s\n", "Evidence:", f.Evidence)
		}
	}
	if d.Diff != nil {
		rule(w, "CHANGES SINCE PREVIOUS SCAN")
		if d.Diff.From.IsZero() {
			fmt.Fprintln(w, "  No previous scan stored; the next scan will show differences.")
		} else {
			fmt.Fprintf(w, "  Compared with scan from %s (id %s)\n\n", d.Diff.From.Format("2006-01-02 15:04 MST"), d.PrevID)
			lines := d.diffLines()
			if len(lines) == 0 {
				fmt.Fprintln(w, "  No changes detected.")
			}
			for _, l := range lines {
				fmt.Fprintf(w, "  %s\n", l.Text)
			}
		}
	}

	// ---- 3. investigation metrics + distribution -------------------------
	rule(w, "INVESTIGATION METRICS")
	for _, m := range view.Metrics {
		fmt.Fprintf(w, "  %-16s %-12s %s\n", m.Label, m.Value, m.Detail)
	}
	rule(w, "INTELLIGENCE DISTRIBUTION")
	fmt.Fprint(w, presentation.ASCIIBars(view.Distribution, 32))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Evidence status:")
	fmt.Fprint(w, presentation.ASCIIBars(view.EvidenceStatus, 32))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Finding confidence (heuristic label, not certainty):")
	fmt.Fprint(w, presentation.ASCIIBars(view.Confidence, 32))

	// ---- 4. entity analysis ----------------------------------------------
	rule(w, "ENTITY ANALYSIS")
	if s := d.Snapshot; s != nil {
		sm := Summarize(s)
		rule(w, "SUMMARY")
		kv(w, "Hosts discovered", fmt.Sprintf("%d (alive %d, not resolving %d, wildcard-only %d)", sm.Hosts, sm.Alive, sm.Dark, sm.WildcardHosts))
		kv(w, "Unique IP addresses", fmt.Sprint(sm.UniqueIPs))
		kv(w, "Findings", fmt.Sprintf("%d high, %d medium, %d low, %d info", sm.High, sm.Medium, sm.Low, sm.Info))
		kv(w, "Sources", fmt.Sprintf("%d queried, %d failed, %d partial (confidence: %s)", sm.Sources, sm.SourcesFailed, sm.SourcesPartial, sm.CollectionConfidence))
		opts := []string{}
		for k, v := range s.Options {
			opts = append(opts, k+"="+v)
		}
		kv(w, "Options", strings.Join(sortedStrings(opts), " "))
		rule(w, "DOMAIN (APEX)")
		ap := s.Apex
		if ap.RDAP != nil {
			kv(w, "Registrar", ap.RDAP.Registrar)
			kv(w, "Created", fdate(ap.RDAP.Created))
			kv(w, "Expires", fdate(ap.RDAP.Expires))
			kv(w, "Last changed", fdate(ap.RDAP.Updated))
			kv(w, "Registry status", strings.Join(ap.RDAP.Status, ", "))
		} else {
			kv(w, "Registration (RDAP)", notAvailable())
		}
		kv(w, "Name servers", joinOr(ap.NS, ", ", "none found"))
		kv(w, "Mail servers (MX)", joinOr(ap.MX, ", ", "none"))
		kv(w, "SPF", spfDisplay(ap))
		kv(w, "DMARC", dmarcDisplay(ap))
		kv(w, "Third-party services", strings.Join(ap.Services, ", "))
		kv(w, "Wildcard DNS", fmt.Sprintf("%v %s", ap.Wildcard, strings.Join(ap.WildcardIPs, ", ")))
		kv(w, "Evidence", strings.Join(ap.Evidence, " "))

		rule(w, fmt.Sprintf("ASSETS (%d)", len(s.Assets)))
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  HOST\tSTATUS\tIP ADDRESSES\tVIA / PROVIDER\tCT FIRST SEEN\tCERTS\tWEB\tTECH")
		rows := assetRows(s)
		for _, r := range rows {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, r.Status, r.IPs, r.Via, r.FirstSeen, r.Certs, r.Web, r.Tech)
		}
		tw.Flush()
		rule(w, "ASSET DETAILS")
		for _, r := range rows {
			fmt.Fprintf(w, "\n  %s  [%s]\n", r.Name, r.Status)
			if r.Sources != "" {
				fmt.Fprintf(w, "      Found by: %s\n", r.Sources)
			}
			for _, line := range r.Details {
				fmt.Fprintf(w, "      %s\n", line)
			}
			fmt.Fprintf(w, "      Evidence: %s\n", r.Evidence)
		}
	}
	if d.Lookalike != nil {
		l, ls := d.Lookalike, SummarizeLookalikes(d.Lookalike)
		rule(w, "LOOK-ALIKE DOMAINS")
		fmt.Fprintf(w, "  Candidates generated: %d | checked: %d | registered: %d | with MX: %d | fresh certificate: %d\n",
			l.Generated, l.Checked, ls.Registered, ls.WithMX, ls.FreshCert)
		fmt.Fprintf(w, "  Risk: %d high, %d medium, %d low, %d likely owned by the target. Certificate checks: %v\n\n", ls.High, ls.Medium, ls.Low, ls.Owned, l.CertChecks)
		if d.LookalikeDiff != nil && !d.LookalikeDiff.From.IsZero() {
			fmt.Fprintf(w, "  Changes since %s:\n", d.LookalikeDiff.From.Format("2006-01-02 15:04"))
			for _, c := range d.LookalikeDiff.Changes {
				fmt.Fprintf(w, "    %-18s %s: %s\n", strings.ToUpper(c.Kind), defangDomain(c.Domain), c.Detail)
			}
			fmt.Fprintln(w)
		}
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  LEVEL\tSCORE\tDOMAIN\tTECHNIQUE\tIP\tMX\tCERT\tNOTES")
		for _, r := range d.lookRows() {
			fmt.Fprintf(tw, "  %s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", strings.ToUpper(r.Level), r.Score, r.Name, r.Technique, r.IPs, r.MX, r.Cert, r.Notes)
		}
		tw.Flush()
	}

	// ---- 5. relationship analysis ----------------------------------------
	rule(w, "RELATIONSHIP ANALYSIS")
	if len(view.Relationships) == 0 {
		fmt.Fprintln(w, "  "+notAvailable())
	}
	for _, r := range view.Relationships {
		fmt.Fprintf(w, "  %-7s %-28s --[%s]--> %-28s %s / %s\n", r.ID, truncate(r.Source, 28), r.Type, truncate(r.Destination, 28), r.Confidence, r.Note)
	}
	if len(view.Relationships) > 40 {
		fmt.Fprintf(w, "  Showing 40 of %d relationships; full data is in investigation.json.\n", len(view.Relationships))
	}

	// ---- 6. source reliability & conflicts -------------------------------
	rule(w, "SOURCE RELIABILITY")
	if len(view.Sources) == 0 {
		fmt.Fprintln(w, "  "+notAvailable())
	}
	for _, src := range view.Sources {
		rel := "not assessed"
		if src.HasReliability {
			rel = fmt.Sprintf("%.2f [%s]", src.Reliability, src.Level)
		}
		fmt.Fprintf(w, "  %-16s records=%-5d status=%-10s reliability=%-18s %s\n",
			truncate(src.Name, 16), src.Records, src.Status, rel, truncate(src.Limitation, 40))
	}
	fmt.Fprintln(w, "  Reliability is a project-defined heuristic based on recorded collection outcomes; it is not a measure of truth.")

	rule(w, "CONFLICTING INTELLIGENCE")
	if len(view.Conflicts) == 0 {
		fmt.Fprintln(w, "  No source disagreements were recorded in this investigation.")
	}
	for _, c := range view.Conflicts {
		fmt.Fprintf(w, "  %s %s / %s (%s)\n", c.ID, c.Field, c.Entity, c.Sources)
		for _, v := range c.Values {
			fmt.Fprintf(w, "      %s\n", v)
		}
		fmt.Fprintf(w, "      %s\n", wrap(c.Why, 80, "      "))
	}

	rule(w, "COVERAGE AND BLIND SPOTS")
	if len(view.Coverage) == 0 {
		fmt.Fprintln(w, "  "+notAvailable())
	}
	for _, c := range view.Coverage {
		fmt.Fprintf(w, "  %-22s %-28s %s\n", truncate(c.ID, 22), truncate(c.Status, 28), truncate(c.Explanation, 60))
	}
	fmt.Fprintln(w, "  Not-collected capabilities are not negative findings.")

	// ---- 7. evidence integrity + evidence records ------------------------
	rule(w, "EVIDENCE INTEGRITY")
	fmt.Fprintln(w, "  "+view.Executive.IntegrityStatus)
	fmt.Fprintln(w, "  A hash proves that recorded bytes are unchanged; it does not authenticate the original source.")
	writeEvidence(w, d)
	renderIntelTXT(w, d)

	// ---- 8. timeline -----------------------------------------------------
	rule(w, "INVESTIGATION TIMELINE")
	if len(view.Timeline) == 0 {
		fmt.Fprintln(w, "  "+notAvailable())
	}
	for _, ev := range view.Timeline {
		fmt.Fprintf(w, "  %-26s %-16s %s\n", truncate(ev.Time, 26), truncate(ev.Category, 16), ev.Detail)
	}

	// ---- 9. risk & priority ----------------------------------------------
	rule(w, "RISK AND PRIORITY ASSESSMENT")
	if s := d.Snapshot; s != nil {
		writeRiskTXT(w, s)
		writeCorrelationsTXT(w, s)
		writeFrameworkTXT(w, s)
		writeLeaksTXT(w, s)
	}
	if len(view.Priorities) == 0 {
		fmt.Fprintln(w, "  No prioritization data in this report.")
	}
	for _, p := range view.Priorities {
		fmt.Fprintf(w, "  %.2f  %-20s %s\n", p.Value, p.Level, p.Entity)
	}
	fmt.Fprintln(w, "  Priority is a relative ranking of what to investigate next, never proof of malicious activity.")

	// ---- 10-14. analyst context ------------------------------------------
	rule(w, "ANALYST NOTES")
	if d.CaseReport != nil && len(d.CaseReport.Case.Notes) > 0 {
		for _, n := range d.CaseReport.Case.Notes {
			fmt.Fprintf(w, "  %s [%s] %s\n", n.ID, n.Type, wrap(n.Text, 84, "      "))
		}
	} else {
		fmt.Fprintln(w, "  "+notAvailable())
	}

	rule(w, "RECOMMENDATIONS")
	if len(view.Recommendations) == 0 {
		fmt.Fprintln(w, "  "+notAvailable())
	}
	for _, r := range view.Recommendations {
		fmt.Fprintf(w, "  %s %s [status: %s]\n      action: %s\n", r.ID, r.Title, r.Status, r.Action)
		if r.Reason != "" {
			fmt.Fprintf(w, "      note: %s\n", r.Reason)
		}
	}

	rule(w, "METHODOLOGY")
	for _, m := range view.Methodology {
		fmt.Fprintf(w, "  - %s\n", m)
	}
	rule(w, "LIMITATIONS")
	for _, l := range view.Limitations {
		fmt.Fprintf(w, "  - %s\n", l)
	}
	rule(w, "FINAL ASSESSMENT")
	fmt.Fprintln(w, wrap(view.FinalAssessment, 88, "  "))

	rule(w, "REPORT INTEGRITY")
	fmt.Fprintln(w, "  Every file in this folder is hashed in SHA256SUMS.txt and can be checked with the Verify command above.")
	if d.Snapshot != nil {
		fmt.Fprintf(w, "  Scan fingerprint: %s (content identifier, not an integrity hash)\n", fingerprint(d.Snapshot))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "End of report.")

	if err := w.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(out, textsafe.TextHTML(buf.String()))
	return err
}

func notAvailable() string { return "Not available in this investigation." }

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return string(r[:1])
	}
	return string(r[:n-1]) + "…"
}

// fingerprint is a stable content identifier, not a security integrity hash.
func fingerprint(s *model.Snapshot) string {
	h := sha256.New()
	for _, a := range s.Assets {
		_, _ = h.Write([]byte(a.Name + "|" + a.DNS.Status + "\n"))
	}
	for _, f := range s.Findings {
		_, _ = h.Write([]byte(f.Severity + "|" + f.Category + "|" + f.Asset + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func writeEvidence(w io.Writer, d *Data) {
	var items []model.Evidence
	switch {
	case d.Snapshot != nil:
		items = defangEvidence(d.Snapshot.Evidence)
	case d.Lookalike != nil:
		items = defangEvidence(d.Lookalike.Evidence)
	}
	if len(items) == 0 {
		return
	}
	rule(w, fmt.Sprintf("EVIDENCE (%d records)", len(items)))
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  ID\tKIND\tSOURCE\tTIME (UTC)\tSTATUS\tBYTES\tSHA-256 (first 16)\tTARGET")
	for _, e := range items {
		h := e.SHA256
		if len(h) > 16 {
			h = h[:16]
		}
		c := ""
		if e.Cached {
			c = " [cached]"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%d\t%s\t%s%s\n", e.ID, e.Kind, e.Source, e.FetchedAt.UTC().Format("2006-01-02 15:04:05 UTC"), e.Status, e.Bytes, h, e.Target, c)
	}
	tw.Flush()
}

func sortedStrings(in []string) []string {
	out := append([]string{}, in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
