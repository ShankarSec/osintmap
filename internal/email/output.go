package email

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"osintmap/internal/fsutil"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/pdf"
	"osintmap/internal/product"
	"osintmap/internal/report"
	"osintmap/internal/textsafe"
)

// Bundle is everything one e-mail run produced.
type Bundle struct {
	Tool      string
	Generated time.Time
	Input     string
	MinScore  int
	All       []*Result // every analysed message
	Campaigns []Campaign
}

// Shown returns the results at or above MinScore (errors are always shown).
func (b *Bundle) Shown() []*Result {
	var out []*Result
	for _, r := range b.All {
		if r.Error != "" || r.Score >= b.MinScore {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Counts returns messages per verdict over all analysed messages.
func (b *Bundle) Counts() (clean, susp, phish, errs int) {
	for _, r := range b.All {
		switch {
		case r.Error != "":
			errs++
		case r.Verdict == VerdictPhishing:
			phish++
		case r.Verdict == VerdictSuspicious:
			susp++
		default:
			clean++
		}
	}
	return
}

// csvSafe neutralises spreadsheet formula injection in untrusted cells.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// WriteBundle creates <reportsDir>/emails/<YYYY-MM-DD_HHMM>/ and returns its path.
func WriteBundle(reportsDir string, b *Bundle) (string, error) {
	dir, err := report.NewFolder(reportsDir, "emails", b.Generated.Local(), "")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(dir, "emails"), fsutil.DirMode); err != nil {
		return dir, err
	}
	shown := b.Shown()
	write := func(name string, data []byte) error {
		return os.WriteFile(filepath.Join(dir, name), data, fsutil.FileMode)
	}

	var buf bytes.Buffer
	renderTXT(&buf, b, shown, dir)
	// BUG-007: mail subjects and findings are untrusted; the plain-text
	// bundle must never carry anchor/script markup from the original message.
	if err := write("summary.txt", []byte(textsafe.TextHTML(buf.String()))); err != nil {
		return dir, err
	}
	buf.Reset()
	if err := summaryTmpl.Execute(&buf, summaryView(b, shown)); err != nil {
		return dir, err
	}
	if err := write("summary.html", buf.Bytes()); err != nil {
		return dir, err
	}
	if err := write("summary.pdf", renderPDF(b, shown)); err != nil {
		return dir, err
	}
	buf.Reset()
	if err := writeIOCs(&buf, shown); err != nil {
		return dir, err
	}
	if err := write("iocs.csv", buf.Bytes()); err != nil {
		return dir, err
	}
	for name, v := range map[string]any{
		"campaigns.json": map[string]any{"generated": b.Generated.UTC(), "campaigns": nonNil(b.Campaigns)},
		"results.json":   map[string]any{"tool": b.Tool, "generated": b.Generated.UTC(), "min_score": b.MinScore, "emails": shown},
		"evidence.json":  evidenceList(b),
		"scan.json":      scanMetadata(filepath.Base(dir), b),
	} {
		j, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return dir, err
		}
		if err := write(name, j); err != nil {
			return dir, err
		}
	}
	for _, r := range shown {
		if r.Error != "" {
			continue
		}
		buf.Reset()
		if err := detailTmpl.Execute(&buf, r); err != nil {
			return dir, err
		}
		if err := write(filepath.Join("emails", r.ID+".html"), buf.Bytes()); err != nil {
			return dir, err
		}
	}
	return dir, evidence.WriteSums(dir)
}

func nonNil(c []Campaign) []Campaign {
	if c == nil {
		return []Campaign{}
	}
	return c
}

// scanMetadata records the central-store identity of one e-mail scan. The
// folder name is the unique scan ID (NewFolder appends -2, -3, ... instead of
// overwriting). Counts are derived from the actual bundle, never hard-coded.
func scanMetadata(id string, b *Bundle) map[string]any {
	clean, susp, phish, errs := b.Counts()
	status := "completed"
	if len(b.All) > 0 && errs == len(b.All) {
		status = "failed"
	} else if errs > 0 {
		status = "incomplete"
	}
	return map[string]any{
		"id": id, "type": "email", "target": b.Input, "status": status,
		"created_at": b.Generated.UTC(), "version": product.Full,
		"counts": map[string]int{
			"analysed": len(b.All), "shown": len(b.Shown()),
			"clean": clean, "suspicious": susp, "phishing": phish,
			"errors": errs, "campaigns": len(b.Campaigns),
		},
		"integrity": "SHA256SUMS.txt",
	}
}

type evidenceRec struct {
	ID          string       `json:"id"`
	File        string       `json:"file"`
	SHA256      string       `json:"sha256"`
	Size        int64        `json:"size"`
	AnalyzedAt  time.Time    `json:"analyzed_at"`
	Source      string       `json:"source"`
	Attachments []Attachment `json:"attachments,omitempty"`
	Error       string       `json:"error,omitempty"`
}

// evidenceList records, for every analysed .eml, its SHA-256 and the hashes
// of its attachments, so each finding traces back to a source file.
func evidenceList(b *Bundle) []evidenceRec {
	out := []evidenceRec{}
	for _, r := range b.All {
		out = append(out, evidenceRec{ID: r.ID, File: r.File, SHA256: r.SHA256, Size: r.Size, AnalyzedAt: r.AnalyzedAt,
			Source: "local .eml file (offline analysis)", Attachments: r.Attachments, Error: r.Error})
	}
	return out
}

func writeIOCs(w *bytes.Buffer, shown []*Result) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"type", "indicator_defanged", "indicator_sha256", "email_id", "email_file", "score", "verdict", "campaign"})
	type row struct{ a []string }
	var rows []row
	seen := map[string]bool{}
	for _, r := range shown {
		for _, ind := range r.Indicators {
			if ind.Type == "subject" {
				continue
			}
			k := ind.Type + ind.Hash + r.ID
			if seen[k] {
				continue
			}
			seen[k] = true
			rows = append(rows, row{[]string{ind.Type, csvSafe(ind.Value), ind.Hash, r.ID, csvSafe(r.File), fmt.Sprint(r.Score), r.Verdict, r.Campaign}})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		for k := 0; k < 4; k++ {
			if rows[i].a[k] != rows[j].a[k] {
				return rows[i].a[k] < rows[j].a[k]
			}
		}
		return false
	})
	for _, r := range rows {
		cw.Write(r.a)
	}
	cw.Flush()
	return cw.Error()
}

// ---- TXT -----------------------------------------------------------------------

func renderTXT(w *bytes.Buffer, b *Bundle, shown []*Result, dir string) {
	clean, susp, phish, errs := b.Counts()
	fmt.Fprintf(w, "OSINTMAP E-MAIL ANALYSIS\nGenerated: %s | Tool: %s\nInput:     %s\nVerify:    osintmap verify \"%s\"\n",
		b.Generated.Format("2006-01-02 15:04:05 MST"), b.Tool, defangPath(b.Input), dir)
	fmt.Fprintln(w, "Safety:    attachments were hashed from a stream only (never opened or executed); all indicators are defanged.")
	fmt.Fprintf(w, "\nSUMMARY\n=======\n  Analysed:   %d messages (%d clean, %d suspicious, %d high-risk phishing, %d errors)\n", len(b.All), clean, susp, phish, errs)
	fmt.Fprintf(w, "  Shown:      %d (min score %d)\n  Campaigns:  %d\n", len(shown), b.MinScore, len(b.Campaigns))
	if len(b.Campaigns) > 0 {
		fmt.Fprintf(w, "\nCAMPAIGNS\n=========\n")
		for _, c := range b.Campaigns {
			fmt.Fprintf(w, "  %s  %d emails  max score %d  %s\n", c.ID, c.Size, c.MaxScore, c.Verdict)
			for _, s := range c.Shared {
				fmt.Fprintf(w, "      shared %-10s %s (%d emails)\n", s.Type, s.Value, s.Count)
			}
		}
	}
	fmt.Fprintf(w, "\nEMAILS\n======\n")
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSCORE\tVERDICT\tFROM\tSUBJECT\tCAMPAIGN")
	for _, r := range shown {
		if r.Error != "" {
			fmt.Fprintf(tw, "%s\t-\tERROR\t%s\t%s\t\n", r.ID, r.File, r.Error)
			continue
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\n", r.ID, r.Score, r.Verdict, r.From, trim(r.Subject, 60), r.Campaign)
	}
	tw.Flush()
	for _, r := range shown {
		if r.Error != "" {
			continue
		}
		fmt.Fprintf(w, "\n--- %s  %s (%d/100) ---\n", r.ID, r.Verdict, r.Score)
		fmt.Fprintf(w, "  File:        %s (sha256 %s)\n  From:        %s\n  Return-Path: %s\n  Reply-To:    %s\n  Sending IP:  %s\n",
			r.File, r.SHA256, r.From, r.ReturnPath, r.ReplyTo, r.SendingIP)
		fmt.Fprintf(w, "  Auth:        SPF=%s DKIM=%s DMARC=%s\n", r.Auth.SPF, r.Auth.DKIM, r.Auth.DMARC)
		for _, d := range r.Auth.DKIMChecked {
			fmt.Fprintf(w, "  DKIM check:  d=%s s=%s -> %s %s\n", d.Domain, d.Selector, d.Result, d.Reason)
		}
		if len(r.Findings) > 0 {
			fmt.Fprintf(w, "  Findings (%d):\n", len(r.Findings))
			for _, f := range r.Findings {
				fmt.Fprintf(w, "    [%s] %s  %s/%s  source=%s\n", f.RuleID, f.Finding, f.Severity, f.Confidence, f.Source)
				fmt.Fprintf(w, "      why: %s\n", f.Explanation)
				if len(f.Evidence) > 0 {
					fmt.Fprintf(w, "      evidence: %s\n", strings.Join(f.Evidence, "; "))
				}
				fmt.Fprintf(w, "      analyst: %s\n", f.Recommendation)
			}
		}
		for _, x := range r.Reasons {
			fmt.Fprintf(w, "    %s\n", x.Text)
		}
		for _, a := range r.Attachments {
			h := a.SHA256
			if h == "" {
				h = a.Skipped
			}
			fmt.Fprintf(w, "  Attachment:  %s (%s, %d bytes) sha256 %s\n", defangName(a.Name), a.ContentType, a.Size, h)
		}
		for i, u := range r.URLs {
			if i >= 20 {
				fmt.Fprintf(w, "  ... %d more URLs (see iocs.csv)\n", len(r.URLs)-20)
				break
			}
			fmt.Fprintf(w, "  URL:         %s %s\n", u.Defanged, strings.Join(u.Flags, ","))
		}
	}
}

func defangPath(s string) string { return s }
func defangName(s string) string { return s }

// ---- PDF -----------------------------------------------------------------------

func renderPDF(b *Bundle, shown []*Result) []byte {
	clean, susp, phish, errs := b.Counts()
	d := pdf.New("osintmap e-mail analysis", "osintmap e-mail analysis · all indicators defanged")
	d.Heading("E-mail analysis summary", 20)
	d.Subtitle(fmt.Sprintf("Generated %s | %s | attachments hashed from a stream only, never opened", b.Generated.Format("2006-01-02 15:04 MST"), b.Tool))
	top := 0
	for _, r := range b.All {
		if r.Score > top {
			top = r.Score
		}
	}
	verdict := Verdict(top)
	d.ScoreBox("Highest e-mail score", top, verdict)
	d.KV("Messages analysed", fmt.Sprintf("%d (%d clean, %d suspicious, %d high-risk phishing, %d errors)", len(b.All), clean, susp, phish, errs))
	d.KV("Shown (min score)", fmt.Sprintf("%d (>= %d)", len(shown), b.MinScore))
	d.KV("Campaigns", fmt.Sprint(len(b.Campaigns)))
	if len(b.Campaigns) > 0 {
		d.Section("Campaigns")
		var rows [][]string
		for _, c := range b.Campaigns {
			var sh []string
			for _, s := range c.Shared {
				sh = append(sh, fmt.Sprintf("%s: %s (%d)", s.Type, s.Value, s.Count))
			}
			rows = append(rows, []string{c.ID, fmt.Sprint(c.Size), pdf.Cell(c.Verdict, fmt.Sprint(c.MaxScore)), strings.Join(sh, "; ")})
		}
		d.Table([]pdf.Col{{Title: "Campaign", Weight: 2, Mono: true}, {Title: "Emails", Weight: 1}, {Title: "Max", Weight: 1}, {Title: "Shared indicators (defanged)", Weight: 9, Mono: true}}, rows)
	}
	d.Section("Messages")
	var rows [][]string
	for _, r := range shown {
		if r.Error != "" {
			rows = append(rows, []string{r.ID, pdf.Cell("info", "ERR"), r.File, r.Error, ""})
			continue
		}
		rows = append(rows, []string{r.ID, pdf.Cell(r.Verdict, fmt.Sprint(r.Score)), r.From, trim(r.Subject, 90), r.Campaign})
	}
	d.Table([]pdf.Col{{Title: "ID", Weight: 2, Mono: true}, {Title: "Score", Weight: 1}, {Title: "From (defanged)", Weight: 4, Mono: true}, {Title: "Subject", Weight: 6}, {Title: "Campaign", Weight: 2, Mono: true}}, rows)
	for _, r := range shown {
		if r.Error != "" {
			continue
		}
		d.Section(fmt.Sprintf("%s  %s (%d/100)", r.ID, r.Verdict, r.Score))
		d.KV("File", r.File)
		d.KV("SHA-256", r.SHA256)
		d.KV("From", r.From)
		if r.ReturnPath != "" {
			d.KV("Return-Path", r.ReturnPath)
		}
		if r.ReplyTo != "" {
			d.KV("Reply-To", r.ReplyTo)
		}
		if r.SendingIP != "" {
			d.KV("Sending IP", r.SendingIP)
		}
		d.KV("Authentication", fmt.Sprintf("SPF=%s DKIM=%s DMARC=%s", r.Auth.SPF, r.Auth.DKIM, r.Auth.DMARC))
		for _, x := range r.Reasons {
			d.Para("• " + x.Text)
		}
		for _, a := range r.Attachments {
			h := a.SHA256
			if h == "" {
				h = a.Skipped
			}
			d.KV("Attachment", fmt.Sprintf("%s (%s, %d bytes)", a.Name, a.ContentType, a.Size))
			d.KV("  SHA-256", h)
		}
	}
	return d.Bytes()
}

// ---- HTML ----------------------------------------------------------------------

const css = `:root{--bg:#f8fafc;--fg:#0f172a;--mut:#64748b;--card:#fff;--bd:#e2e8f0;--hi:#dc2626;--me:#d97706;--ok:#16a34a}
@media (prefers-color-scheme:dark){:root{--bg:#0b1220;--fg:#e2e8f0;--mut:#94a3b8;--card:#111a2e;--bd:#22304a;--hi:#f87171;--me:#fbbf24;--ok:#4ade80}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}h1{font-size:24px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid var(--bd);padding-bottom:4px}
.meta{color:var(--mut);font-size:13px;margin:4px 0 16px}table{border-collapse:collapse;width:100%;background:var(--card);border:1px solid var(--bd)}
th,td{padding:6px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--bd);font-size:13px}code{font:12px ui-monospace,Consolas,monospace;word-break:break-all}
.b{display:inline-block;padding:1px 8px;border-radius:99px;color:#fff;font-size:11px;font-weight:600}.v-High-Risk-Phishing{background:var(--hi)}.v-Suspicious{background:var(--me)}.v-Clean{background:var(--ok)}.v-Error{background:var(--mut)}
`

var funcs = template.FuncMap{"vclass": func(v string) string { return strings.ReplaceAll(v, " ", "-") }}

type sumView struct {
	B                          *Bundle
	Shown                      []*Result
	Clean, Susp, Phish, Errors int
}

func summaryView(b *Bundle, shown []*Result) sumView {
	c, s, p, e := b.Counts()
	return sumView{b, shown, c, s, p, e}
}

var summaryTmpl = template.Must(template.New("s").Funcs(funcs).Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>osintmap e-mail analysis</title><style>` + css + `</style></head><body><main>
<h1>E-mail analysis summary</h1>
<p class="meta">Generated {{.B.Generated.Format "2006-01-02 15:04 MST"}} · {{.B.Tool}} · attachments hashed from a stream only (never opened) · all indicators defanged</p>
<p>{{len .B.All}} messages analysed: {{.Clean}} clean, {{.Susp}} suspicious, {{.Phish}} high-risk phishing, {{.Errors}} errors. Showing score ≥ {{.B.MinScore}}. {{len .B.Campaigns}} campaign(s).</p>
{{if .B.Campaigns}}<h2>Campaigns</h2><table><tr><th>ID</th><th>Emails</th><th>Max score</th><th>Verdict</th><th>Shared indicators (defanged)</th></tr>
{{range .B.Campaigns}}<tr><td><code>{{.ID}}</code></td><td>{{.Size}}</td><td>{{.MaxScore}}</td><td><span class="b v-{{vclass .Verdict}}">{{.Verdict}}</span></td><td>{{range .Shared}}<div>{{.Type}}: <code>{{.Value}}</code> ({{.Count}})</div>{{end}}</td></tr>{{end}}</table>{{end}}
<h2>Messages</h2><table><tr><th>ID</th><th>Score</th><th>Verdict</th><th>From</th><th>Subject</th><th>Campaign</th></tr>
{{range .Shown}}{{if .Error}}<tr><td><code>{{.ID}}</code></td><td>-</td><td><span class="b v-Error">Error</span></td><td colspan="3">{{.File}}: {{.Error}}</td></tr>
{{else}}<tr><td><a href="emails/{{.ID}}.html"><code>{{.ID}}</code></a></td><td>{{.Score}}</td><td><span class="b v-{{vclass .Verdict}}">{{.Verdict}}</span></td><td><code>{{.From}}</code></td><td>{{.Subject}}</td><td><code>{{.Campaign}}</code></td></tr>{{end}}{{end}}</table>
</main></body></html>`))

var detailTmpl = template.Must(template.New("d").Funcs(funcs).Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>E-mail {{.ID}}</title><style>` + css + `</style></head><body><main>
<p><a href="../summary.html">← summary</a></p>
<h1>{{.Subject}}</h1><p class="meta"><span class="b v-{{vclass .Verdict}}">{{.Verdict}}</span> score {{.Score}}/100 · ID <code>{{.ID}}</code>{{if .Campaign}} · campaign <code>{{.Campaign}}</code>{{end}}</p>
<table>
<tr><th>File</th><td>{{.File}} ({{.Size}} bytes)</td></tr><tr><th>SHA-256</th><td><code>{{.SHA256}}</code></td></tr>
<tr><th>From</th><td><code>{{.From}}</code> {{.FromName}}</td></tr><tr><th>Return-Path</th><td><code>{{.ReturnPath}}</code></td></tr>
<tr><th>Reply-To</th><td><code>{{.ReplyTo}}</code></td></tr><tr><th>Sending IP</th><td><code>{{.SendingIP}}</code></td></tr><tr><th>Date</th><td>{{.Date}}</td></tr>
<tr><th>Authentication</th><td>SPF={{.Auth.SPF}} DKIM={{.Auth.DKIM}} DMARC={{.Auth.DMARC}}</td></tr>
{{range .Auth.DKIMChecked}}<tr><th>DKIM check</th><td>d=<code>{{.Domain}}</code> s={{.Selector}} {{.Algorithm}} → <b>{{.Result}}</b> {{.Reason}}</td></tr>{{end}}
</table>
<h2>Findings</h2><table><tr><th>Rule</th><th>Group</th><th>Finding</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Evidence</th><th>Explanation / analyst action</th></tr>
{{range .Findings}}<tr><td><code>{{.RuleID}}</code></td><td>{{.Group}}</td><td>{{.Finding}}</td><td>{{.Severity}}</td><td>{{.Confidence}}</td><td>{{.Source}}</td><td>{{range .Evidence}}<code>{{.}}</code> {{end}}</td><td>{{.Explanation}} {{.Recommendation}}</td></tr>{{end}}</table>
<h2>Why this score</h2><ul>{{range .Reasons}}<li>{{.Text}}</li>{{end}}</ul>
{{if .Attachments}}<h2>Attachments (hashed from a stream, never opened)</h2><table><tr><th>Name</th><th>Type</th><th>Size</th><th>SHA-256</th><th>Flags</th></tr>
{{range .Attachments}}<tr><td>{{.Name}}</td><td>{{.ContentType}}</td><td>{{.Size}}</td><td><code>{{.SHA256}}{{.Skipped}}</code></td><td>{{range .Flags}}{{.}} {{end}}</td></tr>{{end}}</table>{{end}}
{{if .URLs}}<h2>URLs (defanged)</h2><table><tr><th>URL</th><th>Normalized</th><th>Where</th><th>Host (original / parsed)</th><th>Unicode / scripts</th><th>Transformations / warnings</th><th>Flags</th></tr>{{range .URLs}}<tr><td><code>{{.Defanged}}</code></td><td><code>{{.Normalized}}</code></td><td>{{.Where}}</td><td><code>{{.OriginalHost}}</code> / <code>{{.ParsedHost}}</code></td><td>{{range .UnicodeChars}}{{.}} {{end}} {{range .Scripts}}{{.}} {{end}}</td><td>{{range .Transformations}}{{.}} {{end}}{{range .Warnings}}{{.}} {{end}}</td><td>{{range .Flags}}{{.}} {{end}}</td></tr>{{end}}</table>{{end}}
</main></body></html>`))
