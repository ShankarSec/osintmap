package reporting

import (
	"fmt"
	"strings"
)

// RenderMarkdown produces a portable Markdown report.
func RenderMarkdown(in Input, typ Type) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", reportTitle(in, typ))
	if in.CaseID != "" {
		fmt.Fprintf(&b, "**Case:** `%s`\n\n", in.CaseID)
	}
	if !in.Generated.IsZero() {
		fmt.Fprintf(&b, "**Generated:** %s\n\n", in.Generated.UTC().Format("2006-01-02T15:04:05Z"))
	}
	for _, s := range buildSections(in, typ) {
		fmt.Fprintf(&b, "## %s\n\n", s.Title)
		for _, line := range s.Lines {
			fmt.Fprintf(&b, "- %s\n", strings.ReplaceAll(line, "\n", " "))
		}
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
