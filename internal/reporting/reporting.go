// Package reporting renders investigation packages in professional formats.
//
// Deprecated: Sprint 23 consolidated the user-facing report path on the
// original internal/report engine (TXT/HTML/CSV/PDF plus manifest). This
// package is retained as a library for API consumers and backward
// compatibility; it is no longer a second dashboard report path.
//
// It is additive: the legacy internal/report engine is unchanged, and this
// package builds only from data supplied by the caller (no invented findings).
package reporting

import (
	"osintmap/internal/scoring"
	"osintmap/internal/story"
	"time"
)

// Type names the report audience.
type Type string

const (
	TypeExecutive  Type = "executive"
	TypeSOC        Type = "soc"
	TypeDFIR       Type = "dfir"
	TypeManagement Type = "management"
	TypeCompliance Type = "compliance"
	TypeCampaign   Type = "campaign"
	TypeEvidence   Type = "evidence"
)

func Types() []Type {
	return []Type{TypeExecutive, TypeSOC, TypeDFIR, TypeManagement, TypeCompliance, TypeCampaign, TypeEvidence}
}

// Format names the output encoding.
type Format string

const (
	FormatHTML     Format = "html"
	FormatPDF      Format = "pdf"
	FormatJSON     Format = "json"
	FormatMarkdown Format = "markdown"
)

func Formats() []Format { return []Format{FormatHTML, FormatPDF, FormatJSON, FormatMarkdown} }

// Input is the complete, caller-supplied investigation package.
type Input struct {
	Title           string
	CaseID          string
	Generated       time.Time
	Findings        []story.Finding
	Assessment      *scoring.RiskAssessment
	Story           story.Output
	Evidence        []string
	IOCs            []string
	MITRE           []string
	Campaigns       []string
	Authentication  []string
	Recommendations []string
	Limitations     []string
}

// Engine renders reports deterministically.
type Engine struct{}

// Generate renders one report type in one format.
func (e Engine) Generate(in Input, typ Type, format Format) ([]byte, error) {
	switch format {
	case FormatHTML:
		return RenderHTML(in, typ), nil
	case FormatMarkdown:
		return RenderMarkdown(in, typ), nil
	case FormatJSON:
		return RenderJSON(in, typ)
	case FormatPDF:
		return RenderPDF(in, typ), nil
	}
	return nil, &UnsupportedFormat{string(format)}
}

// UnsupportedFormat is returned for an unknown format.
type UnsupportedFormat struct{ Format string }

func (e *UnsupportedFormat) Error() string { return "unsupported report format: " + e.Format }
