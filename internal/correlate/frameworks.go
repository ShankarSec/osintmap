package correlate

import (
	"sort"

	"osintmap/internal/model"
)

// Indicative mapping only. IDs are limited to ones that are stable across
// recent releases: MITRE ATT&CK technique IDs, NIST CSF 2.0 categories and
// OWASP Top 10:2021 categories. It says "this finding relates to X", never
// "you comply / do not comply with X".
var (
	attPhish   = ref("MITRE ATT&CK", "T1566", "Phishing")
	attImp     = ref("MITRE ATT&CK", "T1656", "Impersonation")
	attAcqDom  = ref("MITRE ATT&CK", "T1583.001", "Acquire Infrastructure: Domains")
	attCompDom = ref("MITRE ATT&CK", "T1584.001", "Compromise Infrastructure: Domains")
	attValid   = ref("MITRE ATT&CK", "T1078", "Valid Accounts")
	attCreds   = ref("MITRE ATT&CK", "T1589.001", "Gather Victim Identity Information: Credentials")
	attNet     = ref("MITRE ATT&CK", "T1590", "Gather Victim Network Information")
	attDNS     = ref("MITRE ATT&CK", "T1590.002", "Gather Victim Network Information: DNS")

	nistAM = ref("NIST CSF 2.0", "ID.AM", "Asset Management")
	nistRA = ref("NIST CSF 2.0", "ID.RA", "Risk Assessment")
	nistAA = ref("NIST CSF 2.0", "PR.AA", "Identity Management, Authentication, and Access Control")
	nistDS = ref("NIST CSF 2.0", "PR.DS", "Data Security")
	nistPS = ref("NIST CSF 2.0", "PR.PS", "Platform Security")
	nistIR = ref("NIST CSF 2.0", "PR.IR", "Technology Infrastructure Resilience")
	nistCM = ref("NIST CSF 2.0", "DE.CM", "Continuous Monitoring")

	owCrypto  = ref("OWASP Top 10:2021", "A02", "Cryptographic Failures")
	owMisconf = ref("OWASP Top 10:2021", "A05", "Security Misconfiguration")
	owAuth    = ref("OWASP Top 10:2021", "A07", "Identification and Authentication Failures")
)

func ref(f, id, name string) model.FrameworkRef {
	return model.FrameworkRef{Framework: f, ID: id, Name: name}
}

var byCategory = map[string][]model.FrameworkRef{
	"email-auth":   {attPhish, attImp, nistPS, owMisconf},
	"takeover":     {attCompDom, nistAM, nistPS, owMisconf},
	"tls":          {nistDS, owCrypto},
	"headers":      {nistPS, owMisconf},
	"exposure":     {attNet, nistAM, nistPS, owMisconf},
	"registration": {nistAM, nistRA},
	"dns":          {attDNS, nistAM, nistIR},
	"leaks":        {attValid, attCreds, nistAA, owAuth},
	"lookalike":    {attAcqDom, attPhish, attImp, nistRA, nistCM},
}

// CategoryRefs returns the indicative references for a finding category
// (a copy, so callers may modify it).
func CategoryRefs(category string) []model.FrameworkRef {
	return append([]model.FrameworkRef(nil), byCategory[category]...)
}

func union(lists ...[]model.FrameworkRef) []model.FrameworkRef {
	seen := map[string]bool{}
	var out []model.FrameworkRef
	for _, l := range lists {
		for _, r := range l {
			if k := r.Framework + "|" + r.ID; !seen[k] {
				seen[k] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// FrameworkRow summarises one framework for a snapshot.
type FrameworkRow struct {
	Framework string
	Refs      []string // distinct reference IDs, sorted
	Findings  int      // findings whose category maps to at least one ref of this framework
}

var frameworkOrder = []string{"MITRE ATT&CK", "NIST CSF 2.0", "OWASP Top 10:2021"}

// FrameworkSummary counts, per framework, which references apply to this
// snapshot and how many findings map to it. References come from the finding
// categories present and from the correlations raised. Frameworks with no
// mapped findings or correlations are omitted. The result is an indicative
// navigation aid, not a compliance score.
func FrameworkSummary(s *model.Snapshot) []FrameworkRow {
	if s == nil {
		return nil
	}
	refs := map[string]map[string]bool{}
	count := map[string]int{}
	touch := func(r model.FrameworkRef) {
		if refs[r.Framework] == nil {
			refs[r.Framework] = map[string]bool{}
		}
		refs[r.Framework][r.ID] = true
	}
	for _, f := range s.Findings {
		counted := map[string]bool{}
		for _, r := range byCategory[f.Category] {
			touch(r)
			if !counted[r.Framework] {
				counted[r.Framework] = true
				count[r.Framework]++
			}
		}
	}
	for _, c := range s.Correlations {
		for _, r := range c.Frameworks {
			touch(r)
		}
	}
	var out []FrameworkRow
	for _, fw := range frameworkOrder {
		if len(refs[fw]) == 0 {
			continue
		}
		row := FrameworkRow{Framework: fw, Findings: count[fw]}
		for id := range refs[fw] {
			row.Refs = append(row.Refs, id)
		}
		sort.Strings(row.Refs)
		out = append(out, row)
	}
	return out
}
