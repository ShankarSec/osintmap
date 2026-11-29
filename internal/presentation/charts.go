package presentation

import (
	"fmt"
	"html"
	"math"
	"sort"
	"strings"

	"osintmap/internal/relation"
)

// All SVG generators below escape every string with html.EscapeString and
// derive every coordinate from numeric data. They are safe by construction and
// are the only content the templates mark as trusted HTML.

func colorFor(i int, t Tokens) string {
	if i < 0 || i >= len(t.Chart) {
		return t.Info
	}
	return t.Chart[i]
}

// BarsSVG renders a labelled horizontal bar chart from real counts.
func BarsSVG(title string, buckets []Bucket, t Tokens) string {
	if len(buckets) == 0 {
		return emptySVG(title, t)
	}
	max := 0
	for _, b := range buckets {
		if b.Value > max {
			max = b.Value
		}
	}
	if max <= 0 {
		max = 1
	}
	rowH, top, left, barW := 30.0, 34.0, 150.0, 360.0
	h := top + rowH*float64(len(buckets)) + 12
	w := left + barW + 70
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %.0f %d" role="img" aria-label="%s">`, w, int(h), html.EscapeString(title))
	fmt.Fprintf(&b, `<text x="8" y="18" class="chart-title">%s</text>`, html.EscapeString(title))
	for i, item := range buckets {
		y := top + float64(i)*rowH
		bw := float64(item.Value) / float64(max) * barW
		fmt.Fprintf(&b, `<text x="%d" y="%.1f" class="chart-label">%s</text>`, int(left)-8, y+14, html.EscapeString(item.Label))
		fmt.Fprintf(&b, `<rect x="%d" y="%.1f" width="%.1f" height="15" rx="3" fill="%s"/>`, int(left), y, bw, colorFor(item.Color, t))
		fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="chart-value">%d</text>`, left+bw+8, y+13, item.Value)
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// GaugeSVG renders a transparent denominator-based metric bar.
func GaugeSVG(title string, covered, total int, t Tokens) string {
	if total <= 0 {
		return emptySVG(title, t)
	}
	pct := float64(covered) / float64(total)
	var b strings.Builder
	b.WriteString(`<svg class="chart gauge" viewBox="0 0 420 62" role="img" aria-label="` + html.EscapeString(title) + `">`)
	fmt.Fprintf(&b, `<text x="4" y="14" class="chart-title">%s</text>`, html.EscapeString(title))
	b.WriteString(`<rect x="4" y="24" width="360" height="12" rx="6" fill="` + t.SurfaceAlt + `"/>`)
	fmt.Fprintf(&b, `<rect x="4" y="24" width="%.1f" height="12" rx="6" fill="%s"/>`, 360*pct, t.Accent)
	fmt.Fprintf(&b, `<text x="372" y="35" class="chart-value">%d/%d</text>`, covered, total)
	b.WriteString(`</svg>`)
	return b.String()
}

func emptySVG(title string, t Tokens) string {
	var b strings.Builder
	b.WriteString(`<div class="empty-state"><span class="empty-icon" aria-hidden="true">—</span><div><strong>`)
	b.WriteString(html.EscapeString(title))
	b.WriteString(`</strong><p>`)
	b.WriteString(html.EscapeString(unavailable))
	b.WriteString(`</p></div></div>`)
	return b.String()
}

// TimelineSVG renders a chronological strip. Events must already be sorted.
func TimelineSVG(events []EventLine, t Tokens) string {
	if len(events) == 0 {
		return emptySVG("Investigation timeline", t)
	}
	shown := events
	if len(shown) > 18 {
		shown = append([]EventLine{}, events[len(events)-18:]...)
	}
	var b strings.Builder
	b.WriteString(`<ol class="timeline">`)
	for _, e := range shown {
		b.WriteString(`<li><time>` + html.EscapeString(e.Time) + `</time><span class="tl-cat">` +
			html.EscapeString(e.Category) + `</span><span class="tl-detail">` +
			html.EscapeString(e.Detail) + `</span>`)
		if e.Reference != "" {
			b.WriteString(`<span class="tl-ref">` + html.EscapeString(e.Reference) + `</span>`)
		}
		b.WriteString(`</li>`)
	}
	b.WriteString(`</ol>`)
	return b.String()
}

// GraphSVG renders a bounded, deterministic static relationship diagram.
// Inferred relationships are drawn dashed and labelled in the legend.
func GraphSVG(inv *relation.Investigation, t Tokens, limit int) string {
	if inv == nil || len(inv.Graph.Nodes) == 0 {
		return emptySVG("Entity relationship graph", t)
	}
	if limit <= 0 || limit > 80 {
		limit = 60
	}
	nodes := append([]relation.Node{}, inv.Graph.Nodes...)
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Risk != nodes[j].Risk {
			return nodes[i].Risk > nodes[j].Risk
		}
		return nodes[i].ID < nodes[j].ID
	})
	capped := len(nodes) > limit
	if capped {
		nodes = nodes[:limit]
	}
	keep := map[string]bool{}
	for _, n := range nodes {
		keep[n.ID] = true
	}
	const w, h, cx, cy = 760, 460, 380.0, 230.0
	pos := map[string][2]float64{}
	radius := 110.0
	for i, n := range nodes {
		a := float64(i) / float64(len(nodes)) * math.Pi * 2
		pos[n.ID] = [2]float64{cx + math.Cos(a)*radius, cy + math.Sin(a)*radius}
	}
	var b strings.Builder
	b.WriteString(`<svg class="chart graph" viewBox="0 0 760 460" role="img" aria-label="Entity relationship graph">`)
	for _, e := range inv.Graph.Edges {
		a, oka := pos[e.From]
		z, okz := pos[e.To]
		if !oka || !okz || !keep[e.From] || !keep[e.To] {
			continue
		}
		observed := "false"
		for _, r := range inv.Relationships {
			if r.ID == e.Relationship && r.Observed {
				observed = "true"
			}
		}
		dash := ""
		if observed != "true" {
			dash = ` stroke-dasharray="4 3"`
		}
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-opacity=".45"%s/>`,
			a[0], a[1], z[0], z[1], t.Muted, dash)
	}
	for _, n := range nodes {
		p := pos[n.ID]
		fill := t.Chart[1]
		switch n.Type {
		case "domain":
			fill = t.Accent
		case "ip":
			fill = t.Warning
		case "lookalike":
			fill = t.Danger
		case "ns", "mx", "certificate":
			fill = t.Accent2
		}
		r := 7.0
		if n.Risk >= 70 {
			r = 11
		} else if n.Risk >= 40 {
			r = 9
		}
		label := n.ID
		fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s"><title>%s (%s)</title></circle>`,
			p[0], p[1], r, fill, html.EscapeString(label), html.EscapeString(n.Type))
		if n.Type == "domain" || len(label) <= 26 {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="graph-label">%s</text>`, p[0]+r+3, p[1]+3, html.EscapeString(label))
		}
	}
	b.WriteString(`</svg>`)
	b.WriteString(`<p class="note">Solid links are observed; dashed links are inferred. `)
	if capped {
		b.WriteString(fmt.Sprintf("Showing the %d highest-risk nodes of %d; full data remains in investigation.json. ", limit, len(inv.Graph.Nodes)))
	}
	b.WriteString(`Shared infrastructure never proves ownership.</p>`)
	return b.String()
}

// ASCIIBars renders a simple, honest text histogram for TXT reports.
func ASCIIBars(buckets []Bucket, width int) string {
	if len(buckets) == 0 {
		return "  " + unavailable + "\n"
	}
	if width < 10 {
		width = 40
	}
	max := 0
	for _, b := range buckets {
		if b.Value > max {
			max = b.Value
		}
	}
	if max <= 0 {
		max = 1
	}
	var out strings.Builder
	for _, b := range buckets {
		n := int(float64(b.Value) / float64(max) * float64(width))
		if n < 0 {
			n = 0
		}
		bar := strings.Repeat("#", n)
		if bar == "" && b.Value > 0 {
			bar = "#"
		}
		fmt.Fprintf(&out, "  %-24s %-40s %d\n", truncate(b.Label, 24), bar, b.Value)
	}
	return out.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// CSSBundle returns the shared report stylesheet. It is generated from the
// tokens so HTML reports and dashboard themes never drift apart.
func CSSBundle(t Tokens) string {
	return t.CSS() + `
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--accent)}
h1,h2,h3{line-height:1.25}h1{font-size:28px;margin:0}h2{font-size:19px;margin:0 0 12px}h3{font-size:15px;margin:18px 0 8px}
code,.mono{font:12px ui-monospace,Consolas,monospace;word-break:break-word}
.note{color:var(--muted);font-size:12px}
.wrap{overflow-x:auto;border:1px solid var(--border);border-radius:10px;background:var(--surface)}
table{border-collapse:collapse;width:100%}th,td{padding:8px 11px;text-align:left;vertical-align:top;border-bottom:1px solid var(--border);font-size:13px}
th{position:sticky;top:0;background:var(--surface-2);cursor:pointer;white-space:nowrap}th.ns{cursor:default}
tr:last-child td{border-bottom:0}tbody tr:hover{background:var(--surface-2)}
.badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;letter-spacing:.02em;text-transform:uppercase;background:var(--muted);color:var(--bg)}
.badge.high,.b-High{background:var(--danger);color:#fff}.badge.medium{background:var(--warning);color:#0a1120}
.badge.low,.badge.info{background:var(--info);color:#fff}.badge.conf{background:#3f5a7a;color:#fff}
.badge.ok,.badge.clean{background:var(--success);color:#06231a}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:14px 0}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:14px;box-shadow:0 6px 18px rgba(0,0,0,.12)}
.card b{display:block;font-size:24px;letter-spacing:-.02em}.card span{color:var(--muted);font-size:12px}
.chart{width:100%;height:auto;max-width:820px;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px}
.chart-title{fill:var(--text);font:600 13px system-ui}.chart-label{fill:var(--muted);font:11px system-ui;text-anchor:end}
.chart-value{fill:var(--text);font:600 11px ui-monospace,monospace}.graph-label{fill:var(--muted);font:10px system-ui}
.empty-state{display:flex;gap:12px;align-items:center;padding:18px;border:1px dashed var(--border);border-radius:10px;color:var(--muted);background:var(--surface)}
.empty-state p{margin:2px 0 0;font-size:12px}.empty-icon{font-size:20px}
.timeline{list-style:none;margin:0;padding:0 0 0 14px;border-left:2px solid var(--border)}
.timeline li{position:relative;padding:0 0 14px 16px}.timeline li:before{content:"";position:absolute;left:-21px;top:5px;width:9px;height:9px;border-radius:50%;background:var(--accent)}
.timeline time{font:11px ui-monospace,monospace;color:var(--muted);margin-right:10px}
.tl-cat{display:inline-block;min-width:96px;font-size:11px;font-weight:700;text-transform:uppercase;color:var(--accent-2)}
.tl-detail{font-size:13px}.tl-ref{display:block;font:11px ui-monospace,monospace;color:var(--muted)}
details{border:1px solid var(--border);border-radius:10px;background:var(--surface);padding:10px 14px;margin:8px 0}
summary{cursor:pointer;font-weight:600}
@media print{body{background:#fff;color:#111}.sidebar,.tools,.topbar{display:none!important}.card,.wrap{box-shadow:none}th{position:static}.chart{break-inside:avoid}}
`
}
