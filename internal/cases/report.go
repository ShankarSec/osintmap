package cases

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Report is a complete, self-contained case report model.
type Report struct {
	Format       string       `json:"format"`
	Version      int          `json:"version"`
	GeneratedAt  time.Time    `json:"generated_at"`
	Case         Case         `json:"case"`
	Manifest     Manifest     `json:"manifest"`
	Verification VerifyResult `json:"verification"`
}

// BuildReport assembles every required section from a verified case.
func BuildReport(c Case, m Manifest) Report {
	return Report{Format: CaseFormat, Version: CaseVersion,
		GeneratedAt: time.Now().UTC(), Case: c, Manifest: m, Verification: Verify(c, m)}
}

// JSON renders the case report deterministically.
func (r Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// RenderTXT renders a complete case report as plain text.
func RenderTXT(r Report) string {
	c := r.Case
	var b strings.Builder
	fmt.Fprintf(&b, "OSINTMAP INVESTIGATION CASE REPORT\n")
	fmt.Fprintf(&b, "=================================\n")
	fmt.Fprintf(&b, "Case: %s (%s)\n", c.Name, c.ID)
	fmt.Fprintf(&b, "Status: %s  Created: %s  Updated: %s\n", c.Status,
		fmtTime(c.CreatedAt), fmtTime(c.UpdatedAt))
	fmt.Fprintf(&b, "Integrity: %s (hash %s)\n", verifyLabel(r.Verification), shortHash(r.Manifest.CaseHash))
	b.WriteString("\n1. EXECUTIVE SUMMARY\n")
	fmt.Fprintf(&b, "   %s\n", summary(c))
	b.WriteString("\n2. INVESTIGATION SCOPE\n")
	if len(c.Targets) == 0 {
		b.WriteString("   (no targets recorded)\n")
	}
	for _, t := range c.Targets {
		fmt.Fprintf(&b, "   %s: %s\n", t.Kind, t.Value)
		if t.Note != "" {
			fmt.Fprintf(&b, "       %s\n", t.Note)
		}
	}
	if len(c.Tags) > 0 {
		fmt.Fprintf(&b, "   tags: %s\n", strings.Join(c.Tags, ", "))
	}
	b.WriteString("\n3. TIMELINE (ANALYST NOTES, NEWEST FIRST)\n")
	notes := append([]Note{}, c.Notes...)
	sort.SliceStable(notes, func(i, j int) bool { return notes[i].CreatedAt.After(notes[j].CreatedAt) })
	for _, n := range notes {
		fmt.Fprintf(&b, "   %s [%s] %s: %s\n", fmtTime(n.CreatedAt), n.Type, n.ID, oneLine(n.Text))
	}
	if len(c.AnalystObservations) > 0 {
		b.WriteString("   Analyst-defined observations (not collected evidence):\n")
		obs := append([]AnalystObservation{}, c.AnalystObservations...)
		sort.SliceStable(obs, func(i, j int) bool { return obs[i].At.Before(obs[j].At) })
		for _, o := range obs {
			fmt.Fprintf(&b, "   %s %s=%s %s\n", fmtTime(o.At), o.Subject, o.Value, o.Note)
		}
	}
	b.WriteString("\n4. FINDINGS\n")
	if len(c.Findings) == 0 {
		b.WriteString("   (no findings associated)\n")
	}
	for _, f := range c.Findings {
		fmt.Fprintf(&b, "   %s %s [%s] %s evidence=%s\n", f.ID, f.Title, f.Confidence, f.Asset, strings.Join(f.Evidence, ","))
	}
	b.WriteString("\n5. EVIDENCE REFERENCES (NOT DUPLICATED IN THIS CASE)\n")
	if len(c.EvidenceRefs) == 0 {
		b.WriteString("   (no evidence references)\n")
	}
	for _, e := range c.EvidenceRefs {
		fmt.Fprintf(&b, "   %s\n", e)
	}
	b.WriteString("\n6. RELATIONSHIPS\n")
	if len(c.Relationships) == 0 {
		b.WriteString("   (no relationships associated)\n")
	}
	for _, rel := range c.Relationships {
		fmt.Fprintf(&b, "   %s %s --[%s]--> %s (%s)\n", rel.ID, rel.Source, rel.Type, rel.Dest, rel.Confidence)
	}
	b.WriteString("\n7. SOURCE RELIABILITY / STATUS\n")
	if len(c.SourceStatus) == 0 {
		b.WriteString("   (no source status recorded)\n")
	}
	for _, s := range c.SourceStatus {
		fmt.Fprintf(&b, "   %s: %s %s\n", s.Name, s.Status, s.Error)
	}
	b.WriteString("\n8. CONFLICTS\n")
	conflicts := 0
	for _, n := range c.Notes {
		if n.Type == NoteHypothesis && strings.Contains(strings.ToLower(n.Text), "conflict") {
			conflicts++
		}
	}
	fmt.Fprintf(&b, "   %d analyst-noted conflict(s). Source-level disagreements are reported by `osintmap sources conflicts`.\n", conflicts)
	b.WriteString("\n9. LIMITATIONS\n")
	fmt.Fprintf(&b, "   Case notes are analyst-authored and are not collected evidence.\n")
	fmt.Fprintf(&b, "   Evidence is referenced by stable ID; the original snapshot remains the source of truth.\n")
	fmt.Fprintf(&b, "   A hash proves integrity of the case bytes, not authenticity of any source.\n")
	for _, w := range r.Verification.Warnings {
		fmt.Fprintf(&b, "   warning: %s\n", w)
	}
	b.WriteString("\n10. UNRESOLVED QUESTIONS\n")
	questions := 0
	for _, n := range c.Notes {
		if n.Type == NoteQuestion {
			questions++
			fmt.Fprintf(&b, "   %s: %s\n", n.ID, oneLine(n.Text))
		}
	}
	if questions == 0 {
		b.WriteString("   (none recorded)\n")
	}
	b.WriteString("\n11. INTEGRITY MANIFEST\n")
	fmt.Fprintf(&b, "   format=%s version=%d algorithm=%s\n", r.Manifest.Format, r.Manifest.Version, r.Manifest.Algorithm)
	fmt.Fprintf(&b, "   case_hash=%s generated=%s\n", r.Manifest.CaseHash, fmtTime(r.Manifest.GeneratedAt))
	fmt.Fprintf(&b, "   verification=%s\n", verifyLabel(r.Verification))
	for _, p := range r.Verification.Problems {
		fmt.Fprintf(&b, "   problem: %s\n", p)
	}
	return b.String()
}

func summary(c Case) string {
	switch {
	case c.Status == "archived":
		return "Archived investigation preserving context, evidence references and analyst reasoning."
	case c.Status == "closed":
		return "Closed investigation. Findings and unresolved questions are preserved for review."
	case len(c.Findings) == 0:
		return "Open investigation with no findings associated yet; no conclusion should be drawn."
	default:
		return fmt.Sprintf("Open investigation with %d finding(s), %d evidence reference(s) and %d analyst note(s).",
			len(c.Findings), len(c.EvidenceRefs), len(c.Notes))
	}
}

func verifyLabel(v VerifyResult) string {
	if v.OK {
		return "VERIFIED"
	}
	return "FAILED"
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "n/a"
	}
	return t.UTC().Format(time.RFC3339)
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

func shortHash(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}
