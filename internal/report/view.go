// Package report renders scan results as TXT, HTML and CSV, builds the
// dated report folders and writes the SHA-256 manifest.
package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	cases "osintmap/internal/cases"
	"osintmap/internal/coverage"
	"osintmap/internal/defang"
	"osintmap/internal/evidence"
	"osintmap/internal/model"
	"osintmap/internal/priority"
	"osintmap/internal/relation"
	"osintmap/internal/repro"
	"osintmap/internal/sources"
)

func defangDomain(s string) string { return defang.Domain(s) }

// defangEvidence returns display-safe copies of evidence records. The raw
// target remains in evidence.json for machine use; human-facing TXT/HTML/PDF
// tables must not present third-party URLs as live links (BUG-018).
func defangEvidence(in []model.Evidence) []model.Evidence {
	out := make([]model.Evidence, len(in))
	copy(out, in)
	for i := range out {
		out[i].Target = defang.URL(out[i].Target)
	}
	return out
}

// Data is everything a report can contain; nil sections are skipped.
type Data struct {
	Tool          string
	Domain        string
	Kind          string // scan | lookalike | diff
	Generated     time.Time
	Folder        string // absolute path: used for writing only, never printed (BUG-076)
	Snapshot      *model.Snapshot
	PrevID        string
	Diff          *model.Diff
	Lookalike     *model.LookalikeScan
	LookalikeDiff *model.LookalikeDiff
	ShowAll       bool // include unregistered look-alikes in the tables

	// Phases 5-11 are additive: nil/empty keeps the original report output.
	Provenance      []evidence.Provenance
	Investigation   *relation.Investigation
	Reliability     []sources.Reliability
	Disagreements   []sources.Disagreement
	Priorities      []priority.Score
	Recommendations []priority.AnnotatedRecommendation
	Coverage        *coverage.Coverage
	ReproManifest   *repro.Manifest
	CaseReport      *cases.Report
}

type Summary struct {
	Hosts, Alive, Dark, WildcardHosts, UniqueIPs, WithCerts int
	High, Medium, Low, Info                                 int
	Sources, SourcesFailed, SourcesPartial                  int
	CollectionConfidence                                    string // "High", "Medium", "Low"
	RiskOverall                                             int
	RiskLevel                                               string // "" when no risk score was computed
	SourceTrust                                             string // verified | partial | unavailable
	ExposedServices, OpenProtocols, ThirdParty              int
}

func Summarize(s *model.Snapshot) Summary {
	var sm Summary
	if s == nil {
		return sm
	}
	ips := map[string]bool{}
	for _, a := range s.Assets {
		sm.Hosts++
		if a.Alive {
			sm.Alive++
		} else {
			sm.Dark++
		}
		if a.WildcardMatch {
			sm.WildcardHosts++
		}
		if a.CT != nil && a.CT.CertCount > 0 {
			sm.WithCerts++
		}
		for _, ip := range a.DNS.IPs() {
			ips[ip] = true
		}
	}
	sm.UniqueIPs = len(ips)
	for _, f := range s.Findings {
		switch f.Severity {
		case model.SevHigh:
			sm.High++
		case model.SevMedium:
			sm.Medium++
		case model.SevLow:
			sm.Low++
		default:
			sm.Info++
		}
	}
	sm.Sources = len(s.Sources)
	for _, r := range s.Sources {
		if r.Error != "" {
			sm.SourcesFailed++
		} else if r.Partial {
			sm.SourcesPartial++
		}
	}
	sm.CollectionConfidence = collectionConfidence(sm.Sources, sm.SourcesFailed, sm.SourcesPartial)
	switch {
	case sm.Sources == 0 || sm.SourcesFailed == sm.Sources:
		sm.SourceTrust = "unavailable"
	case sm.SourcesFailed > 0 || sm.SourcesPartial > 0:
		sm.SourceTrust = "partial"
	default:
		sm.SourceTrust = "verified"
	}
	protocols := map[string]bool{}
	for _, a := range s.Assets {
		if a.Alive && a.Web != nil && a.Web.Status > 0 {
			sm.ExposedServices++
			if strings.HasPrefix(strings.ToLower(a.Web.URL), "https://") {
				protocols["https"] = true
			} else {
				protocols["http"] = true
			}
		}
		for _, hint := range a.Hints {
			h := strings.ToLower(hint)
			for _, proto := range []string{"smtp", "imap", "pop3", "ldap", "rdp", "ssh", "ftp", "http", "https"} {
				if strings.Contains(h, proto) {
					protocols[proto] = true
				}
			}
		}
	}
	if len(s.Apex.MX) > 0 {
		protocols["smtp"] = true
	}
	sm.OpenProtocols = len(protocols)
	sm.ThirdParty = len(s.Apex.Services)
	if s.Risk != nil {
		sm.RiskOverall = s.Risk.Overall
		sm.RiskLevel = s.Risk.Level
	}
	return sm
}

// collectionConfidence rates how complete the passive picture is based on
// how many sources succeeded, failed or returned partial data.
func collectionConfidence(total, failed, partial int) string {
	if total == 0 {
		return "N/A"
	}
	switch {
	case failed == 0 && partial == 0:
		return "High"
	case failed == 0:
		return "Medium"
	case failed*2 < total:
		return "Medium"
	default:
		return "Low"
	}
}

type LookSummary struct {
	Generated, Checked, Registered, WithMX, FreshCert, High, Medium, Low, Owned int
}

func SummarizeLookalikes(l *model.LookalikeScan) LookSummary {
	var s LookSummary
	if l == nil {
		return s
	}
	s.Generated, s.Checked, s.Registered = l.Generated, l.Checked, l.Registered
	for _, c := range l.Candidates {
		if !c.Registered {
			continue
		}
		if len(c.MX) > 0 {
			s.WithMX++
		}
		if c.FreshCert {
			s.FreshCert++
		}
		switch c.Level {
		case "high":
			s.High++
		case "medium":
			s.Medium++
		case "low":
			s.Low++
		case "owned":
			s.Owned++
		}
	}
	return s
}

func fdate(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format("2006-01-02")
}

func joinOr(list []string, sep, empty string) string {
	if len(list) == 0 {
		return empty
	}
	return strings.Join(list, sep)
}

type assetRow struct {
	Name, Status, StatusClass string
	IPs, Via                  string
	FirstSeen, Certs          string
	Web, Tech                 string
	Sources                   string
	Details                   []string
	Findings                  int
	Evidence                  string
}

func assetRows(s *model.Snapshot) []assetRow {
	fcount := map[string]int{}
	for _, f := range s.Findings {
		fcount[f.Asset]++
	}
	rows := make([]assetRow, 0, len(s.Assets))
	for _, a := range s.Assets {
		r := assetRow{Name: a.Name, Findings: fcount[a.Name], Sources: strings.Join(a.Sources, ", "), Evidence: strings.Join(a.Evidence, " ")}
		switch {
		case a.Alive && a.WildcardMatch:
			r.Status, r.StatusClass = "wildcard", "wild"
		case a.Alive:
			r.Status, r.StatusClass = "alive", "alive"
		case a.DNS.Status == "error":
			r.Status, r.StatusClass = "dns error", "dark"
		default:
			r.Status, r.StatusClass = "dark", "dark"
		}
		r.IPs = joinOr(a.DNS.IPs(), ", ", "")
		var via []string
		if a.DNS.CNAME != "" {
			via = append(via, "CNAME "+a.DNS.CNAME)
		}
		via = append(via, a.Hints...)
		r.Via = strings.Join(via, "; ")
		if a.CT != nil {
			r.FirstSeen = fdate(a.CT.FirstSeen)
			if a.CT.CertCount > 0 {
				r.Certs = fmt.Sprintf("%d", a.CT.CertCount)
				if a.CT.LatestNotAfter != nil {
					r.Certs += " (latest exp. " + fdate(a.CT.LatestNotAfter) + ")"
				}
			}
		}
		if a.Web != nil {
			if a.Web.Error != "" {
				r.Web = "no response"
			} else {
				r.Web = fmt.Sprintf("%d", a.Web.Status)
				if a.Web.Title != "" {
					r.Web += " " + a.Web.Title
				}
			}
			r.Tech = strings.Join(a.Web.Tech, ", ")
		}
		d := &r.Details
		*d = append(*d, "DNS status: "+a.DNS.Status)
		if len(a.PassiveIPs) > 0 {
			*d = append(*d, "Historical IPs (passive DNS): "+strings.Join(a.PassiveIPs, ", "))
		}
		if a.CT != nil && a.CT.LatestIssuer != "" {
			*d = append(*d, "Latest CT issuer: "+a.CT.LatestIssuer)
		}
		if w := a.Web; w != nil {
			*d = append(*d, "Probed URL: "+w.URL)
			if w.Redirect != "" {
				*d = append(*d, "Redirects to: "+w.Redirect)
			}
			if w.Server != "" {
				*d = append(*d, "Server: "+w.Server)
			}
			if w.TLS != nil {
				line := fmt.Sprintf("TLS: issuer %q, valid %s to %s", w.TLS.Issuer, w.TLS.NotBefore.Format("2006-01-02"), w.TLS.NotAfter.Format("2006-01-02"))
				if w.TLS.Problem != "" {
					line += " - PROBLEM: " + w.TLS.Problem
				}
				*d = append(*d, line)
			}
			if len(w.MissingHeaders) > 0 {
				*d = append(*d, "Missing headers: "+strings.Join(w.MissingHeaders, ", "))
			}
			if w.HTTPSError != "" {
				*d = append(*d, "HTTPS attempt: "+w.HTTPSError)
			}
			if w.Error != "" {
				*d = append(*d, "Probe error: "+w.Error)
			}
		}
		rows = append(rows, r)
	}
	return rows
}

type diffLine struct{ Kind, Text string }

func (d *Data) diffLines() []diffLine {
	if d.Diff == nil {
		return nil
	}
	df := d.Diff
	var out []diffLine
	for _, h := range df.NewHosts {
		out = append(out, diffLine{"new", "NEW HOST  " + h})
	}
	for _, h := range df.RemovedHosts {
		out = append(out, diffLine{"removed", "REMOVED  " + h + " (no longer seen in sources or DNS)"})
	}
	for _, h := range df.WentAlive {
		out = append(out, diffLine{"new", "NOW RESOLVES  " + h})
	}
	for _, h := range df.WentDark {
		out = append(out, diffLine{"removed", "STOPPED RESOLVING  " + h})
	}
	render := func(prefix string, cs []model.Change) {
		for _, c := range cs {
			var txt string
			switch {
			case len(c.Added)+len(c.Removed) > 0:
				var parts []string
				if len(c.Added) > 0 {
					parts = append(parts, "added: "+strings.Join(c.Added, ", "))
				}
				if len(c.Removed) > 0 {
					parts = append(parts, "removed: "+strings.Join(c.Removed, ", "))
				}
				txt = strings.Join(parts, " | ")
			default:
				txt = fmt.Sprintf("%s -> %s", noneIfEmpty(c.Old), noneIfEmpty(c.New))
			}
			out = append(out, diffLine{"changed", fmt.Sprintf("%s%s: %s: %s", prefix, c.Asset, c.Field, txt)})
		}
	}
	render("CHANGED  ", df.ApexChanges)
	render("CHANGED  ", df.Changes)
	for _, f := range df.NewFindings {
		out = append(out, diffLine{"finding-new", fmt.Sprintf("NEW FINDING [%s]  %s - %s", strings.ToUpper(f.Severity), f.Asset, f.Title)})
	}
	for _, f := range df.ResolvedFindings {
		out = append(out, diffLine{"finding-resolved", fmt.Sprintf("RESOLVED  [%s] %s - %s", strings.ToUpper(f.Severity), f.Asset, f.Title)})
	}
	return out
}

type lookRow struct {
	Name, Technique, Level string
	Score                  int
	IPs, MX, NS, Cert      string
	Notes                  string
	Registered             bool
}

func (d *Data) lookRows() []lookRow {
	if d.Lookalike == nil {
		return nil
	}
	var rows []lookRow
	for _, c := range d.Lookalike.Candidates {
		if !c.Registered && !d.ShowAll {
			continue
		}
		name := defang.Domain(c.Domain)
		if c.Unicode != "" {
			name = defang.Domain(c.Unicode) + " (" + defang.Domain(c.Domain) + ")"
		}
		r := lookRow{Name: name, Technique: c.Technique, Level: c.Level, Score: c.Score, Registered: c.Registered,
			IPs: defang.Domain(joinOr(append(append([]string{}, c.A...), c.AAAA...), ", ", "")), MX: defang.Domain(strings.Join(c.MX, ", ")),
			NS: defang.Domain(strings.Join(c.NS, ", ")), Notes: strings.Join(c.Notes, "; ")}
		if c.CertCount > 0 {
			r.Cert = fmt.Sprintf("%d, latest %s", c.CertCount, fdate(c.LatestCert))
			if c.FreshCert {
				r.Cert += " (FRESH)"
			}
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool { return false })
	return rows
}

func noneIfEmpty(s string) string {
	if s == "" {
		return "(none)"
	}
	return `"` + s + `"`
}

// DiffText returns the scan differences as plain one-line strings (for the CLI).
func (d *Data) DiffText() []string {
	var out []string
	for _, l := range d.diffLines() {
		out = append(out, l.Text)
	}
	return out
}

// FolderName is the report folder's own name (no parent directories). Exported
// reports show only this, so they never disclose the local filesystem layout.
func (d *Data) FolderName() string {
	if d.Folder == "" {
		return ""
	}
	return filepath.Base(d.Folder)
}
