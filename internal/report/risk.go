package report

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"osintmap/internal/defang"
	"osintmap/internal/model"
	"osintmap/internal/score"
)

// maxRiskAssets limits how many assets get a reason list in the reports.
const maxRiskAssets = 15

type riskRow struct {
	Asset   string
	Score   int
	Level   string
	Reasons []string
}

// riskRows returns the top assets that actually carry risk.
func riskRows(r *model.RiskReport) []riskRow {
	if r == nil {
		return nil
	}
	var out []riskRow
	for _, a := range r.Assets {
		if a.Score == 0 || len(out) >= maxRiskAssets {
			continue
		}
		row := riskRow{Asset: a.Asset, Score: a.Score, Level: a.Level}
		for _, x := range a.Reasons {
			row.Reasons = append(row.Reasons, x.Text)
		}
		out = append(out, row)
	}
	return out
}

// maskEmail keeps reports useful without printing full staff mailboxes:
// "alice@example.com" -> "a***@example.com".
func maskEmail(e string) string {
	i := strings.LastIndexByte(e, '@')
	if i <= 0 {
		return e
	}
	first, _ := utf8.DecodeRuneInString(e) // rune-safe for non-ASCII mailboxes
	return string(first) + "***" + e[i:]
}

type leakRow struct {
	Severity, Provider, Kind, Asset, Subject, Title, Detail, Evidence string
	Count                                                             int
}

func leakRows(l *model.LeakReport) []leakRow {
	if l == nil {
		return nil
	}
	var out []leakRow
	for _, m := range l.Matches {
		out = append(out, leakRow{Severity: m.Severity, Provider: m.Provider, Kind: m.Kind, Asset: m.Asset,
			Subject: maskEmail(m.Subject), Title: m.Title, Detail: defang.Text(m.Detail), Evidence: strings.Join(m.Evidence, " "), Count: m.Count})
	}
	return out
}

func writeRiskTXT(w io.Writer, s *model.Snapshot) {
	r := s.Risk
	if r == nil {
		return
	}
	rule(w, "RISK SCORE")
	kv(w, "Domain risk", fmt.Sprintf("%d / 100 (%s)", r.Overall, strings.ToUpper(r.Level)))
	for _, e := range r.Explanation {
		fmt.Fprintf(w, "  - %s\n", wrap(e, 90, "    "))
	}
	rows := riskRows(r)
	if len(rows) == 0 {
		fmt.Fprintln(w, "  No assets carry risk points.")
	}
	for _, row := range rows {
		fmt.Fprintf(w, "\n  %-40s %3d/100  %s\n", row.Asset, row.Score, strings.ToUpper(row.Level))
		for _, x := range row.Reasons {
			fmt.Fprintf(w, "      %s\n", x)
		}
	}
}

func writeLeaksTXT(w io.Writer, s *model.Snapshot) {
	l := s.Leaks
	if l == nil {
		return
	}
	rule(w, fmt.Sprintf("LEAKS AND EXPOSURE (%d matches)", len(l.Matches)))
	fmt.Fprintf(w, "  Checked %s UTC. Passwords are never stored; addresses are masked here (full values: evidence/snapshot files).\n\n", l.CheckedAt.Format("2006-01-02 15:04"))
	for _, p := range l.Providers {
		res := p.Status
		if p.Error != "" {
			res += " - " + p.Error
		}
		c := ""
		if p.Cached {
			c = " [cached]"
		}
		fmt.Fprintf(w, "  provider %-11s %d match(es)  %s%s  %s\n", p.Name, p.Matches, res, c, strings.Join(p.Evidence, " "))
	}
	fmt.Fprintln(w)
	for _, m := range leakRows(l) {
		cnt := ""
		if m.Count > 0 {
			cnt = fmt.Sprintf(" (%d)", m.Count)
		}
		fmt.Fprintf(w, "  [%s] %s  %s  %s%s  via %s  evidence: %s\n", strings.ToUpper(m.Severity), m.Asset, m.Subject, m.Title, cnt, m.Provider, m.Evidence)
	}
}

// riskLevelClass maps a risk level to the badge CSS classes already in the HTML report.
func riskLevelClass(level string) string {
	switch level {
	case "critical", "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	}
	return "info"
}

var _ = score.HighRiskThreshold
