package story

import (
	"fmt"
	"sort"
	"strings"

	"osintmap/internal/correlate"
	"osintmap/internal/model"
)

func frameworkRefs(category string) []model.FrameworkRef { return correlate.CategoryRefs(category) }

// Recommendations maps finding groups to conservative, actionable advice.
// Advice never instructs the analyst to visit a suspected site or open a file.
func Recommendations(findings []Finding, campaigns int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, f := range findings {
		switch {
		case strings.HasPrefix(f.RuleID, "AUTH-SPF-FAIL") || f.RuleID == "EMAIL-AUTH-003":
			add("Verify the sender through a known channel; do not rely on SPF alone.")
		case strings.HasPrefix(f.RuleID, "AUTH-DMARC") || f.RuleID == "EMAIL-AUTH-006":
			add("Check the From domain's DMARC policy and alignment before trusting the message.")
		case strings.HasPrefix(f.RuleID, "AUTH-DKIM"):
			add("Preserve the original .eml so the DKIM verification can be independently repeated.")
		case strings.HasPrefix(f.RuleID, "EMAIL-ATT"):
			add("Do not open attachments; analyse the recorded SHA-256 in an isolated environment.")
		case strings.HasPrefix(f.RuleID, "EMAIL-URL"):
			add("Do not follow links; inspect the defanged URL and its recorded raw hash.")
		case strings.HasPrefix(f.RuleID, "EMAIL-IDENT"):
			add("Confirm payment or credential requests out of band using a previously known contact.")
		}
	}
	if campaigns > 0 {
		add("Block or monitor the shared infrastructure recorded in the campaign clusters.")
	}
	sort.Strings(out)
	return out
}

// EvidenceSummary lists unique evidence values referenced by findings.
func EvidenceSummary(findings []Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		for _, e := range f.Evidence {
			if e == "" || seen[e] {
				continue
			}
			seen[e] = true
			out = append(out, e)
		}
	}
	sort.Strings(out)
	return out
}

// CampaignSummary renders campaign counts without inventing attribution.
func CampaignSummary(names []string) string {
	if len(names) == 0 {
		return "No campaigns were identified."
	}
	return fmt.Sprintf("%d campaign(s) identified: %s.", len(names), strings.Join(names, "; "))
}

// MITRESummary reuses the existing indicative framework mapping in
// internal/correlate; it never claims compliance or attribution.
func MITRESummary(findings []Finding) []string {
	categories := map[string]bool{}
	for _, f := range findings {
		switch f.Group {
		case "authentication":
			categories["email-auth"] = true
		case "identity":
			categories["lookalike"] = true
		case "url":
			categories["lookalike"] = true
		case "attachment":
			categories["exposure"] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range []string{"email-auth", "lookalike", "exposure", "dns", "leaks"} {
		if !categories[c] {
			continue
		}
		for _, r := range frameworkRefs(c) {
			line := r.Framework + " " + r.ID + " " + r.Name
			if !seen[line] {
				seen[line] = true
				out = append(out, line)
			}
		}
	}
	return out
}
