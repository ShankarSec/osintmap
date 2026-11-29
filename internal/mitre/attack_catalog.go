// Package mitre maps OSINTMAP findings to a curated MITRE ATT&CK Enterprise
// catalogue. It is an indicative mapping aid: it never claims attribution,
// compliance or that an adversary actually used a technique.
package mitre

// Technique is one curated ATT&CK technique with its primary tactic and
// optional sub-techniques. IDs are stable across recent ATT&CK releases.
type Technique struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Tactic   string         `json:"tactic"`
	Subtechs []Subtechnique `json:"subtechniques,omitempty"`
}

type Subtechnique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Catalog is the ordered, curated technique set used by the mapping engine.
var Catalog = []Technique{
	{ID: "T1590", Name: "Gather Victim Network Information", Tactic: "Reconnaissance"},
	{ID: "T1590.002", Name: "Gather Victim Network Information: DNS", Tactic: "Reconnaissance"},
	{ID: "T1589.001", Name: "Gather Victim Identity Information: Credentials", Tactic: "Reconnaissance"},
	{ID: "T1583.001", Name: "Acquire Infrastructure: Domains", Tactic: "Resource Development"},
	{ID: "T1584.001", Name: "Compromise Infrastructure: Domains", Tactic: "Resource Development"},
	{ID: "T1566", Name: "Phishing", Tactic: "Initial Access", Subtechs: []Subtechnique{
		{ID: "T1566.001", Name: "Spearphishing Attachment"},
		{ID: "T1566.002", Name: "Spearphishing Link"},
	}},
	{ID: "T1656", Name: "Impersonation", Tactic: "Initial Access"},
	{ID: "T1078", Name: "Valid Accounts", Tactic: "Defense Evasion"},
	{ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution"},
	{ID: "T1204", Name: "User Execution", Tactic: "Execution"},
	{ID: "T1547", Name: "Boot or Logon Autostart Execution", Tactic: "Persistence"},
	{ID: "T1027", Name: "Obfuscated Files or Information", Tactic: "Defense Evasion"},
	{ID: "T1562", Name: "Impair Defenses", Tactic: "Defense Evasion"},
	{ID: "T1552", Name: "Unsecured Credentials", Tactic: "Credential Access"},
	{ID: "T1110", Name: "Brute Force", Tactic: "Credential Access"},
	{ID: "T1087", Name: "Account Discovery", Tactic: "Discovery"},
	{ID: "T1105", Name: "Ingress Tool Transfer", Tactic: "Command and Control"},
	{ID: "T1567", Name: "Exfiltration Over Web Service", Tactic: "Exfiltration"},
	{ID: "T1486", Name: "Data Encrypted for Impact", Tactic: "Impact"},
	{ID: "T1490", Name: "Inhibit System Recovery", Tactic: "Impact"},
}

var byID = func() map[string]Technique {
	m := map[string]Technique{}
	for _, t := range Catalog {
		m[t.ID] = t
	}
	return m
}()

// Lookup returns a technique by exact ID (including sub-technique IDs).
func Lookup(id string) (Technique, bool) {
	t, ok := byID[id]
	return t, ok
}

// Tactics returns the tactics present in the catalog, in first-seen order.
func Tactics() []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range Catalog {
		if !seen[t.Tactic] {
			seen[t.Tactic] = true
			out = append(out, t.Tactic)
		}
	}
	return out
}

// Resolve returns the parent technique ID for a sub-technique ID.
func Resolve(id string) string {
	if _, ok := byID[id]; ok {
		return id
	}
	for _, t := range Catalog {
		for _, s := range t.Subtechs {
			if s.ID == id {
				return t.ID
			}
		}
	}
	return ""
}
