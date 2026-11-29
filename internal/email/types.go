// Package email analyses suspected phishing e-mails (.eml) offline.
//
// Safety guarantees, enforced by construction:
//   - attachments are never opened, decoded to disk, executed or rendered:
//     their bytes are streamed through SHA-256 and discarded;
//   - results only ever contain defanged URLs, domains, addresses and IPs
//     (the raw values exist only inside the analyser and in irreversible
//     SHA-256 indicator hashes used for clustering);
//   - no network traffic except DNS TXT lookups of DKIM public keys (optional).
package email

import (
	"time"

	"osintmap/internal/auth"
	"osintmap/internal/scoring"
)

// Verdicts.
const (
	VerdictClean      = "Clean"
	VerdictSuspicious = "Suspicious"
	VerdictPhishing   = "High-Risk Phishing"
)

// Verdict thresholds on the 0-100 score.
const (
	SuspiciousFrom = 30
	PhishingFrom   = 60
)

// Reason is one scoring rule that fired. Reasons remain the (unchanged)
// scoring representation kept for backward compatibility with older reports.
type Reason struct {
	Category string `json:"category"`
	Points   int    `json:"points"`
	Text     string `json:"text"`
}

// Finding is the structured, evidence-backed form of one detection. It is
// additive: older results simply have no "findings" array. Groups keep the
// different kinds of observation separate so a passing SPF result is never
// presented as proof that a message is benign.
type Finding struct {
	RuleID         string   `json:"rule_id"`
	Group          string   `json:"group"` // authentication | identity | content | url | attachment | campaign | overall
	Category       string   `json:"category"`
	Finding        string   `json:"finding"`
	Severity       string   `json:"severity"`   // high | medium | low | info
	Confidence     string   `json:"confidence"` // high | medium | low
	Explanation    string   `json:"explanation"`
	Evidence       []string `json:"evidence,omitempty"` // defanged values only
	Source         string   `json:"source"`             // where the evidence was observed
	Recommendation string   `json:"recommendation"`
}

// Auth is the sender-authentication picture of one message.
type Auth struct {
	SPF         string       `json:"spf"`   // pass|fail|softfail|neutral|none|temperror|permerror|unknown
	DKIM        string       `json:"dkim"`  // taken from Authentication-Results
	DMARC       string       `json:"dmarc"` // idem
	ARServer    string       `json:"ar_server,omitempty"`
	DKIMChecked []DKIMResult `json:"dkim_verified,omitempty"` // our own cryptographic check
}

// DKIMResult is the outcome of verifying one DKIM-Signature ourselves.
type DKIMResult struct {
	Domain          string `json:"domain"` // defanged
	Selector        string `json:"selector"`
	Algorithm       string `json:"algorithm"`
	Result          string `json:"result"` // pass | fail | none | temperror | permerror
	Reason          string `json:"reason,omitempty"`
	AlignedWithFrom bool   `json:"aligned_with_from"`
}

// Attachment describes one MIME attachment. The content itself is never kept.
type Attachment struct {
	Name        string   `json:"name"` // sanitised
	ContentType string   `json:"content_type"`
	Size        int64    `json:"size"` // decoded bytes (0 when skipped)
	SHA256      string   `json:"sha256,omitempty"`
	Skipped     string   `json:"skipped,omitempty"` // e.g. "exceeds 25 MB cap: not hashed"
	Flags       []string `json:"flags,omitempty"`
}

// URLInfo is one extracted URL, stored defanged only. The additive evidence
// fields record how the analyser interpreted the original value without ever
// putting a live URL into a report: RawSHA256 binds the record to the bytes in
// the source .eml, and every textual field is defanged.
type URLInfo struct {
	Defanged string   `json:"defanged"`
	Domain   string   `json:"domain"` // defanged
	Where    string   `json:"where"`  // header | text | html-href | html-src | html-text | form
	Flags    []string `json:"flags,omitempty"`

	RawSHA256            string   `json:"raw_sha256,omitempty"`
	Normalized           string   `json:"normalized,omitempty"` // defanged, safe normal form
	OriginalHost         string   `json:"original_host,omitempty"`
	ParsedHost           string   `json:"parsed_host,omitempty"` // after bounded decoding / IDNA
	Path                 string   `json:"path,omitempty"`
	Query                string   `json:"query,omitempty"`
	Fragment             string   `json:"fragment,omitempty"`
	UnicodeChars         []string `json:"unicode_chars,omitempty"`
	Scripts              []string `json:"scripts,omitempty"`
	EncodingObservations []string `json:"encoding_observations,omitempty"`
	Transformations      []string `json:"transformations,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
	DecodeRounds         int      `json:"decode_rounds,omitempty"`
}

// Indicator is one shareable IOC. Hash is SHA-256 of the raw normalised value
// and is what clustering compares; Value is the defanged display form.
type Indicator struct {
	Type  string `json:"type"` // ip | domain | url | email | sha256 | subject
	Value string `json:"value"`
	Hash  string `json:"hash"`
}

// Result is the full analysis of one message.
type Result struct {
	ID         string `json:"id"`     // first 12 hex of the message SHA-256
	File       string `json:"file"`   // file name only
	SHA256     string `json:"sha256"` // of the .eml file
	Size       int64  `json:"size"`
	Error      string `json:"error,omitempty"`
	Date       string `json:"date,omitempty"`
	Subject    string `json:"subject"`             // defanged
	From       string `json:"from"`                // defanged address
	FromName   string `json:"from_name,omitempty"` // defanged
	ReturnPath string `json:"return_path,omitempty"`
	ReplyTo    string `json:"reply_to,omitempty"`
	SendingIP  string `json:"sending_ip,omitempty"` // defanged
	Auth       Auth   `json:"auth"`
	// AuthIndependent is populated only when Options.AuthResolver is supplied.
	// It is additive: legacy scores, reasons, findings and JSON are unchanged
	// when independent evaluation is not enabled.
	AuthIndependent *auth.AuthAssessment `json:"auth_independent,omitempty"`
	URLs            []URLInfo            `json:"urls,omitempty"`
	// URLsOmitted records how many URLs were dropped from URLs by the 300-item
	// display cap. They are still scored and listed in Indicators.
	URLsOmitted int          `json:"urls_omitted,omitempty"`
	Attachments []Attachment `json:"attachments,omitempty"`
	Indicators  []Indicator  `json:"indicators,omitempty"`
	Score       int          `json:"score"`
	Verdict     string       `json:"verdict"`
	Reasons     []Reason     `json:"reasons"`
	Findings    []Finding    `json:"findings,omitempty"`
	Campaign    string       `json:"campaign,omitempty"`
	AnalyzedAt  time.Time    `json:"analyzed_at"`

	// assessment is the shared-scoring view of this result. It is unexported
	// so existing JSON reports are byte-identical; use Assessment() to read it.
	assessment *scoring.RiskAssessment
}

// Assessment returns the shared RiskAssessment for this message, or nil when
// the message could not be analysed.
func (r *Result) Assessment() *scoring.RiskAssessment {
	if r == nil {
		return nil
	}
	return r.assessment
}

// SharedIndicator explains why emails were grouped.
type SharedIndicator struct {
	Type  string `json:"type"`
	Value string `json:"value"` // defanged
	Hash  string `json:"hash"`
	Count int    `json:"count"`
}

// Campaign is a deterministic group of related emails.
type Campaign struct {
	ID        string            `json:"id"`
	Emails    []string          `json:"emails"` // Result IDs
	Size      int               `json:"size"`
	MaxScore  int               `json:"max_score"`
	Verdict   string            `json:"verdict"`
	Shared    []SharedIndicator `json:"shared_indicators"`
	FirstDate string            `json:"first_date,omitempty"`
	LastDate  string            `json:"last_date,omitempty"`
}
