// Package presentation is the shared, read-only view layer for OSINTMap.
//
// It converts existing investigation artefacts into structured presentation
// data and owns the visual design tokens used by HTML reports, charts and PDF
// exports. It never changes, recomputes or invents investigation results:
// every value is an aggregation of data that already exists in a snapshot or
// in a Phase 5-11 artefact.
package presentation

import (
	"fmt"
	"strings"
)

// Theme identifies one of the three supported visual themes.
type Theme string

const (
	ThemeMidnight Theme = "midnight"
	ThemeArctic   Theme = "arctic"
	ThemeCyber    Theme = "cyber"
)

// Tokens is the design-token set shared by every presentation surface.
type Tokens struct {
	Name       Theme     `json:"name"`
	Label      string    `json:"label"`
	Background string    `json:"background"`
	Surface    string    `json:"surface"`
	SurfaceAlt string    `json:"surface_alt"`
	Border     string    `json:"border"`
	Text       string    `json:"text"`
	Muted      string    `json:"muted"`
	Accent     string    `json:"accent"`
	Accent2    string    `json:"accent_2"`
	Success    string    `json:"success"`
	Warning    string    `json:"warning"`
	Danger     string    `json:"danger"`
	Info       string    `json:"info"`
	Chart      [5]string `json:"chart"`
	Dark       bool      `json:"dark"`
}

// Palette returns the token set for a theme. Unknown themes fall back to
// Midnight so a malformed preference can never break rendering.
func Palette(theme Theme) Tokens {
	switch theme {
	case ThemeArctic:
		return Tokens{Name: ThemeArctic, Label: "Arctic",
			Background: "#eef2f7", Surface: "#ffffff", SurfaceAlt: "#f6f8fb",
			Border: "#d6dde8", Text: "#122033", Muted: "#5d6b7f",
			Accent: "#155e75", Accent2: "#0f766e", Success: "#15803d",
			Warning: "#b45309", Danger: "#b91c1c", Info: "#1d4ed8",
			Chart: [5]string{"#155e75", "#0f766e", "#1d4ed8", "#b45309", "#6d28d9"}, Dark: false}
	case ThemeCyber:
		return Tokens{Name: ThemeCyber, Label: "Cyber",
			Background: "#080d16", Surface: "#0d1626", SurfaceAlt: "#111d31",
			Border: "#1f3550", Text: "#dce8f5", Muted: "#8298b3",
			Accent: "#38bdf8", Accent2: "#2dd4bf", Success: "#34d399",
			Warning: "#fbbf24", Danger: "#f87171", Info: "#60a5fa",
			Chart: [5]string{"#38bdf8", "#2dd4bf", "#60a5fa", "#fbbf24", "#a78bfa"}, Dark: true}
	default:
		return Tokens{Name: ThemeMidnight, Label: "Midnight",
			Background: "#0a1120", Surface: "#0f1a2e", SurfaceAlt: "#14223a",
			Border: "#243450", Text: "#e2ecf7", Muted: "#93a4bd",
			Accent: "#4d9fff", Accent2: "#2dd4bf", Success: "#3ecf8e",
			Warning: "#e3a844", Danger: "#ef6b73", Info: "#6ba8ff",
			Chart: [5]string{"#4d9fff", "#2dd4bf", "#6ba8ff", "#e3a844", "#a78bfa"}, Dark: true}
	}
}

// ParseTheme normalises a theme name from storage or a query parameter.
func ParseTheme(s string) Theme {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(ThemeArctic):
		return ThemeArctic
	case string(ThemeCyber):
		return ThemeCyber
	default:
		return ThemeMidnight
	}
}

// CSS returns the token block for a theme. It is the single source of truth for
// colours in the HTML report and in the dashboard; no component hardcodes a
// colour that is already defined here.
func (t Tokens) CSS() string {
	vars := [][2]string{
		{"--bg", t.Background}, {"--surface", t.Surface}, {"--surface-2", t.SurfaceAlt},
		{"--border", t.Border}, {"--text", t.Text}, {"--muted", t.Muted},
		{"--accent", t.Accent}, {"--accent-2", t.Accent2}, {"--success", t.Success},
		{"--warning", t.Warning}, {"--danger", t.Danger}, {"--info", t.Info},
		{"--chart-1", t.Chart[0]}, {"--chart-2", t.Chart[1]}, {"--chart-3", t.Chart[2]},
		{"--chart-4", t.Chart[3]}, {"--chart-5", t.Chart[4]},
	}
	var b strings.Builder
	b.WriteString(":root{\n")
	for _, kv := range vars {
		fmt.Fprintf(&b, "  %s:%s;\n", kv[0], kv[1])
	}
	b.WriteString("}\n")
	return b.String()
}

// ThemeOptions lists the supported themes in display order.
func ThemeOptions() []Theme { return []Theme{ThemeMidnight, ThemeArctic, ThemeCyber} }
