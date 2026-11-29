// Package iocs extracts, validates, enriches and correlates indicators of
// compromise. Every validation finding is emitted through internal/scoring so
// IOC quality issues are explainable risk factors, not silent drops.
package iocs

// Type names are stable strings used in JSON and in relationship endpoints.
type Type string

const (
	TypeIPv4        Type = "ipv4"
	TypeIPv6        Type = "ipv6"
	TypeDomain      Type = "domain"
	TypeURL         Type = "url"
	TypeEmail       Type = "email"
	TypeMD5         Type = "md5"
	TypeSHA1        Type = "sha1"
	TypeSHA256      Type = "sha256"
	TypeSHA512      Type = "sha512"
	TypeBitcoin     Type = "bitcoin"
	TypeEthereum    Type = "ethereum"
	TypeMonero      Type = "monero"
	TypeTelegram    Type = "telegram"
	TypeDiscord     Type = "discord"
	TypePhone       Type = "phone"
	TypeUsername    Type = "username"
	TypeSocial      Type = "social"
	TypeHostname    Type = "hostname"
	TypeFilename    Type = "filename"
	TypeRegistryKey Type = "registry_key"
	TypeWindowsPath Type = "windows_path"
	TypeLinuxPath   Type = "linux_path"
	TypeMutex       Type = "mutex"
)

// Validation is the outcome of validating one candidate indicator.
type Validation string

const (
	Valid         Validation = "valid"
	Malformed     Validation = "malformed"
	DefangedValue Validation = "defanged"
	Encoded       Validation = "encoded"
	Duplicate     Validation = "duplicate"
	Suspicious    Validation = "suspicious"
)

// Indicator is one normalised IOC. Value is always defanged for display;
// RawHash binds the record to the original bytes without storing them.
type Indicator struct {
	Type       Type        `json:"type"`
	Value      string      `json:"value"` // defanged
	RawHash    string      `json:"raw_hash"`
	RawSHA256  string      `json:"raw_sha256,omitempty"`
	Source     string      `json:"source,omitempty"`
	Context    string      `json:"context,omitempty"`
	Validation Validation  `json:"validation"`
	Confidence string      `json:"confidence,omitempty"`
	Reason     string      `json:"reason,omitempty"`
	Enrichment *Enrichment `json:"enrichment,omitempty"`
}
