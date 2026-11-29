package reporting

import (
	"fmt"
	"html"
	"strings"
)

// RenderHTML produces a self-contained, escaped HTML report (no CDN assets).
func RenderHTML(in Input, typ Type) []byte {
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
	fmt.Fprintf(&b, "<title>%s</title>", html.EscapeString(reportTitle(in, typ)))
	b.WriteString("<style>body{font-family:system-ui,sans-serif;max-width:60rem;margin:2rem auto;color:#152033;line-height:1.5}")
	b.WriteString("h1,h2{color:#0b3d66}code{background:#eef3f9;padding:.1rem .3rem}li{margin:.3rem 0}</style></head><body>")
	fmt.Fprintf(&b, "<h1>%s</h1>", html.EscapeString(reportTitle(in, typ)))
	if in.CaseID != "" {
		fmt.Fprintf(&b, "<p>Case: <code>%s</code></p>", html.EscapeString(in.CaseID))
	}
	if !in.Generated.IsZero() {
		fmt.Fprintf(&b, "<p>Generated: %s</p>", html.EscapeString(in.Generated.UTC().Format("2006-01-02T15:04:05Z")))
	}
	for _, s := range buildSections(in, typ) {
		fmt.Fprintf(&b, "<h2>%s</h2><ul>", html.EscapeString(s.Title))
		for _, line := range s.Lines {
			fmt.Fprintf(&b, "<li>%s</li>", html.EscapeString(line))
		}
		b.WriteString("</ul>")
	}
	b.WriteString("</body></html>")
	return []byte(b.String())
}
