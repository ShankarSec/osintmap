// Package model holds the data types shared by every osintmap module.
package model

import "time"

// SnapshotVersion 2 adds Leaks and Risk (Stage 6). Version 1 snapshots (Stages
// 1-5) are still readable: the new sections are simply absent.
const SnapshotVersion = 2

const (
	SevHigh   = "high"
	SevMedium = "medium"
	SevLow    = "low"
	SevInfo   = "info"
)

// SevRank orders severities (higher = worse).
func SevRank(s string) int {
	switch s {
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	}
	return 0
}

type Evidence struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // http | dns | rdap | tls
	Source    string    `json:"source"`
	Target    string    `json:"target"`
	FetchedAt time.Time `json:"fetched_at"`
	Status    string    `json:"status"`
	Bytes     int       `json:"bytes"`
	SHA256    string    `json:"sha256"`
	Cached    bool      `json:"cached,omitempty"`
	Note      string    `json:"note,omitempty"`
}

type DNSRecords struct {
	Status string   `json:"status"` // ok | nxdomain | error
	A      []string `json:"a,omitempty"`
	AAAA   []string `json:"aaaa,omitempty"`
	CNAME  string   `json:"cname,omitempty"`
	// CNAMEStatus is the confirmed state of the CNAME target: nxdomain, exists,
	// unknown, or empty when no confirmation was attempted.
	CNAMEStatus string `json:"cname_status,omitempty"`
}

// IPs returns A and AAAA addresses together.
func (d DNSRecords) IPs() []string {
	out := make([]string, 0, len(d.A)+len(d.AAAA))
	out = append(out, d.A...)
	return append(out, d.AAAA...)
}

type CTSummary struct {
	CertCount      int        `json:"cert_count"`
	FirstSeen      *time.Time `json:"first_seen,omitempty"`
	LatestNotAfter *time.Time `json:"latest_not_after,omitempty"`
	LatestIssuer   string     `json:"latest_issuer,omitempty"`
}

type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SANs      []string  `json:"sans,omitempty"`
	Problem   string    `json:"problem,omitempty"`
}

type WebInfo struct {
	URL            string    `json:"url"`
	Status         int       `json:"status"`
	Server         string    `json:"server,omitempty"`
	PoweredBy      string    `json:"powered_by,omitempty"`
	Title          string    `json:"title,omitempty"`
	Redirect       string    `json:"redirect,omitempty"`
	Tech           []string  `json:"tech,omitempty"`
	MissingHeaders []string  `json:"missing_headers,omitempty"`
	TLS            *CertInfo `json:"tls,omitempty"`
	HTTPSError     string    `json:"https_error,omitempty"`
	Error          string    `json:"error,omitempty"`
}

type Asset struct {
	Name          string     `json:"name"`
	Type          string     `json:"type"` // apex | subdomain
	Sources       []string   `json:"sources"`
	Alive         bool       `json:"alive"`
	WildcardMatch bool       `json:"wildcard_match,omitempty"`
	DNS           DNSRecords `json:"dns"`
	PassiveIPs    []string   `json:"passive_ips,omitempty"`
	CT            *CTSummary `json:"ct,omitempty"`
	Hints         []string   `json:"hints,omitempty"`
	Web           *WebInfo   `json:"web,omitempty"`
	Evidence      []string   `json:"evidence,omitempty"`
}

type RDAP struct {
	Registrar   string     `json:"registrar,omitempty"`
	Created     *time.Time `json:"created,omitempty"`
	Expires     *time.Time `json:"expires,omitempty"`
	Updated     *time.Time `json:"updated,omitempty"`
	Nameservers []string   `json:"nameservers,omitempty"`
	Status      []string   `json:"status,omitempty"`
}

type Apex struct {
	NS           []string `json:"ns,omitempty"`
	MX           []string `json:"mx,omitempty"`
	TXT          []string `json:"txt,omitempty"`
	SPF          []string `json:"spf,omitempty"`
	DMARC        string   `json:"dmarc,omitempty"`
	Services     []string `json:"services,omitempty"`
	RDAP         *RDAP    `json:"rdap,omitempty"`
	LookupErrors int      `json:"lookup_errors,omitempty"`
	// Tri-state support: a failed lookup is "unknown", never "absent".
	NSFailed     bool     `json:"ns_failed,omitempty"`
	MXFailed     bool     `json:"mx_failed,omitempty"`
	TXTFailed    bool     `json:"txt_failed,omitempty"`
	DMARCFailed  bool     `json:"dmarc_failed,omitempty"`
	DMARCRecords int      `json:"dmarc_records,omitempty"` // number of v=DMARC1 records published
	Wildcard     bool     `json:"wildcard"`
	WildcardIPs  []string `json:"wildcard_ips,omitempty"`
	// WildcardUnknown: a wildcard probe hit a DNS failure, so "no wildcard" is not proven.
	WildcardUnknown bool `json:"wildcard_unknown,omitempty"`
	// RDAPError records why registration data is missing ("" = fetched or not attempted).
	RDAPError string   `json:"rdap_error,omitempty"`
	Evidence  []string `json:"evidence,omitempty"`
}

type SourceResult struct {
	Name       string   `json:"name"`
	Count      int      `json:"count"`
	Error      string   `json:"error,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`
	DurationMs int64    `json:"duration_ms"`
	// Partial is true when the source returned some data but the collection is
	// known to be incomplete (a later page failed, or a page limit was hit).
	// PartialReason says why. Old snapshots simply lack these fields.
	Partial       bool   `json:"partial,omitempty"`
	PartialReason string `json:"partial_reason,omitempty"`
}

type Finding struct {
	ID             string   `json:"id"`
	Severity       string   `json:"severity"`
	Category       string   `json:"category"`
	Asset          string   `json:"asset"`
	Title          string   `json:"title"`
	Detail         string   `json:"detail,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
	// Confidence is how well the evidence supports the finding being real
	// (high | medium | low). It is NOT severity: a high-severity finding can be
	// low-confidence (e.g. an unconfirmed takeover candidate). Empty on
	// snapshots written before 0.13.
	Confidence string `json:"confidence,omitempty"`
}

// Key identifies a finding across scans (IDs are not stable, keys are).
func (f Finding) Key() string { return f.Category + "|" + f.Asset + "|" + f.Title }

type Snapshot struct {
	Version    int               `json:"version"`
	Tool       string            `json:"tool"`
	Domain     string            `json:"domain"`
	StartedAt  time.Time         `json:"started_at"`
	FinishedAt time.Time         `json:"finished_at"`
	Options    map[string]string `json:"options"`
	Sources    []SourceResult    `json:"sources"`
	Apex       Apex              `json:"apex"`
	Assets     []Asset           `json:"assets"`
	Findings   []Finding         `json:"findings"`
	Evidence   []Evidence        `json:"evidence"`
	Lookalikes *LookalikeScan    `json:"lookalikes,omitempty"`
	Leaks      *LeakReport       `json:"leaks,omitempty"`
	// Correlations are cross-module risk narratives (version 0.11+). Old snapshots lack them.
	Correlations []Correlation `json:"correlations,omitempty"`
	Risk         *RiskReport   `json:"risk,omitempty"`
}

// LeakMatch is one exposure record correlated with an asset or e-mail address.
// It never contains passwords or other secrets, only that an exposure exists.
type LeakMatch struct {
	Provider string   `json:"provider"`
	Kind     string   `json:"kind"`    // credential-exposure | infostealer | breach | listed
	Subject  string   `json:"subject"` // asset name or e-mail address the match belongs to
	Asset    string   `json:"asset"`   // asset the match is attached to (apex when unknown)
	Title    string   `json:"title"`
	Count    int      `json:"count,omitempty"`
	Date     string   `json:"date,omitempty"`
	Severity string   `json:"severity"`
	Detail   string   `json:"detail,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

type LeakProviderResult struct {
	Name     string   `json:"name"`
	Status   string   `json:"status"` // ok | skipped | rate-limited | error
	Matches  int      `json:"matches"`
	Cached   bool     `json:"cached,omitempty"`
	Error    string   `json:"error,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

type LeakReport struct {
	CheckedAt time.Time            `json:"checked_at"`
	Emails    []string             `json:"emails,omitempty"` // addresses that were correlated
	Providers []LeakProviderResult `json:"providers"`
	Matches   []LeakMatch          `json:"matches"`
}

// RiskReason is one scoring rule that fired; Points are the raw points before
// the per-category cap.
type RiskReason struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	Points   int    `json:"points"`
	Text     string `json:"text"`
}

type AssetRisk struct {
	Asset string `json:"asset"`
	Score int    `json:"score"`
	Level string `json:"level"`
	// HasHigh is true when at least one High-severity finding contributed. Such
	// an asset is never labelled below "high", whatever its numeric score.
	HasHigh    bool           `json:"has_high,omitempty"`
	Categories map[string]int `json:"categories,omitempty"` // capped points per category
	Reasons    []RiskReason   `json:"reasons"`
}

type RiskReport struct {
	Overall     int      `json:"overall"`
	Level       string   `json:"level"`
	TopAsset    string   `json:"top_asset,omitempty"`
	TopScore    int      `json:"top_score"`
	Penalty     int      `json:"penalty"` // diminishing bonus for several distinct high-risk assets
	HighRisk    int      `json:"high_risk_assets"`
	Explanation []string `json:"explanation"`
	// Incomplete lists reasons the scan could not see the whole picture; a low
	// score from such a scan does not mean low risk.
	Incomplete []string    `json:"incomplete,omitempty"`
	Assets     []AssetRisk `json:"assets"` // highest score first
}

type LookalikeCandidate struct {
	Domain      string     `json:"domain"`
	Unicode     string     `json:"unicode,omitempty"`
	Technique   string     `json:"technique"`
	Registered  bool       `json:"registered"`
	A           []string   `json:"a,omitempty"`
	AAAA        []string   `json:"aaaa,omitempty"`
	NS          []string   `json:"ns,omitempty"`
	MX          []string   `json:"mx,omitempty"`
	CertCount   int        `json:"cert_count,omitempty"`
	LatestCert  *time.Time `json:"latest_cert,omitempty"`
	FreshCert   bool       `json:"fresh_cert,omitempty"`
	LikelyOwned bool       `json:"likely_owned,omitempty"`
	// OwnershipBasis lists the signals behind LikelyOwned, or the single weak
	// signal that was seen but judged insufficient (shared infrastructure).
	OwnershipBasis []string `json:"ownership_basis,omitempty"`
	DNSErrors      int      `json:"dns_errors,omitempty"`
	Score          int      `json:"score"`
	Level          string   `json:"level"` // high | medium | low | none | owned
	Notes          []string `json:"notes,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
}

type LookalikeScan struct {
	Version    int       `json:"version"`
	Tool       string    `json:"tool"`
	Domain     string    `json:"domain"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Generated  int       `json:"generated"`
	Checked    int       `json:"checked"`
	Registered int       `json:"registered"`
	CertChecks bool      `json:"cert_checks"`
	// ResolverRewritesNXDOMAIN: a control name under .invalid (which can never
	// exist, RFC 6761) resolved, so the resolver invents answers for missing
	// names and every "registered" result below is unreliable (BUG-040).
	ResolverRewritesNXDOMAIN bool                 `json:"resolver_rewrites_nxdomain,omitempty"`
	Candidates               []LookalikeCandidate `json:"candidates"`
	Evidence                 []Evidence           `json:"evidence,omitempty"`
}

// Change is one field-level difference between two scans.
type Change struct {
	Asset   string   `json:"asset"`
	Field   string   `json:"field"`
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Old     string   `json:"old,omitempty"`
	New     string   `json:"new,omitempty"`
}

type Diff struct {
	Domain           string    `json:"domain"`
	From             time.Time `json:"from"`
	To               time.Time `json:"to"`
	NewHosts         []string  `json:"new_hosts,omitempty"`
	RemovedHosts     []string  `json:"removed_hosts,omitempty"`
	WentAlive        []string  `json:"went_alive,omitempty"`
	WentDark         []string  `json:"went_dark,omitempty"`
	Changes          []Change  `json:"changes,omitempty"`
	ApexChanges      []Change  `json:"apex_changes,omitempty"`
	NewFindings      []Finding `json:"new_findings,omitempty"`
	ResolvedFindings []Finding `json:"resolved_findings,omitempty"`
}

// Total counts every individual difference (used for the one-line summary).
func (d *Diff) Total() int {
	if d == nil {
		return 0
	}
	return len(d.NewHosts) + len(d.RemovedHosts) + len(d.WentAlive) + len(d.WentDark) +
		len(d.Changes) + len(d.ApexChanges) + len(d.NewFindings) + len(d.ResolvedFindings)
}

type LookalikeChange struct {
	Domain string `json:"domain"`
	Kind   string `json:"kind"` // new-registration | mx-added | cert-issued | level-up | level-down | dropped
	Detail string `json:"detail"`
}

type LookalikeDiff struct {
	Domain  string            `json:"domain"`
	From    time.Time         `json:"from"`
	To      time.Time         `json:"to"`
	Changes []LookalikeChange `json:"changes"`
}

// FrameworkRef is an indicative pointer into a public framework (MITRE ATT&CK,
// NIST CSF 2.0, OWASP Top 10:2021). It is a navigation aid, not a compliance verdict.
type FrameworkRef struct {
	Framework string `json:"framework"`
	ID        string `json:"id"`
	Name      string `json:"name"`
}

// Correlation links findings from different modules into one explainable
// narrative. It never changes the numeric risk score; Confidence says how well
// the observed facts support the narrative, not how bad the outcome would be.
type Correlation struct {
	ID         string         `json:"id"`
	Rule       string         `json:"rule"`
	Severity   string         `json:"severity"`
	Confidence string         `json:"confidence"` // high | medium | low
	Title      string         `json:"title"`
	Narrative  string         `json:"narrative"`
	Basis      []string       `json:"basis"` // finding keys / look-alike / leak facts it rests on
	Evidence   []string       `json:"evidence,omitempty"`
	Caveats    []string       `json:"caveats,omitempty"`
	Frameworks []FrameworkRef `json:"frameworks,omitempty"`
}
