// Package timeline adds historical observations, a change-aware safe diff and
// an investigation timeline to OSINTMap. It reuses the existing JSON snapshots
// and diff engine; no storage migration or new database is introduced.
package timeline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"osintmap/internal/diff"
	"osintmap/internal/model"
)

// Observation is the history of one entity across stored scans.
type Observation struct {
	Entity     string    `json:"entity"`
	Type       string    `json:"type"` // domain | host | ip | certificate | lookalike | email
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Count      int       `json:"count"`
	Status     string    `json:"status"` // current | historical | unknown | removed
	Source     string    `json:"source"`
	Hash       string    `json:"hash,omitempty"`
	Evidence   []string  `json:"evidence,omitempty"`
	Confidence string    `json:"confidence"`

	lastScan int // internal: index of the last scan that counted this entity
}

// Event is one chronological, provenance-bearing investigation fact.
type Event struct {
	ID              string    `json:"id"`
	Type            string    `json:"type"`
	Entity          string    `json:"entity"`
	OldValue        string    `json:"old_value,omitempty"`
	NewValue        string    `json:"new_value,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
	Source          string    `json:"source"`
	Evidence        []string  `json:"evidence,omitempty"`
	Explanation     string    `json:"explanation"`
	CollectionIssue bool      `json:"collection_issue,omitempty"`
	// SourceEventTime is left empty when the provider did not report one. It
	// is never guessed from the collection time.
	SourceEventTime string `json:"source_event_time,omitempty"`
}

// collectionIssues returns human-readable reasons the snapshot may be
// incomplete. Absence from an incomplete snapshot is not a removal.
func collectionIssues(s *model.Snapshot) []string {
	if s == nil {
		return []string{"snapshot is missing"}
	}
	var out []string
	for _, src := range s.Sources {
		if src.Error != "" {
			out = append(out, "source "+src.Name+" failed: "+src.Error)
		}
		if src.Partial {
			out = append(out, "source "+src.Name+" was partial: "+src.PartialReason)
		}
	}
	if s.Apex.WildcardUnknown {
		out = append(out, "wildcard probe failed")
	}
	if s.Apex.RDAPError != "" {
		out = append(out, "RDAP failed: "+s.Apex.RDAPError)
	}
	for _, a := range s.Assets {
		if a.DNS.Status == "error" {
			out = append(out, "DNS lookup failed for "+a.Name)
		}
		if a.Web != nil && a.Web.Error != "" {
			out = append(out, "probe failed for "+a.Name)
		}
	}
	return out
}

// SafeDiff compares two snapshots without interpreting a collection failure
// as a genuine removal. Suppressed items are reported as warnings and as
// timeline events, never silently dropped.
func SafeDiff(prev, cur *model.Snapshot) (*model.Diff, []string) {
	d := diff.Scan(prev, cur)
	if d == nil {
		return &model.Diff{}, []string{"diff engine returned no result"}
	}
	pIssues, cIssues := collectionIssues(prev), collectionIssues(cur)
	var warnings []string
	if len(pIssues) > 0 || len(cIssues) > 0 {
		why := "collection incomplete: " + strings.Join(append(append([]string{}, pIssues...), cIssues...), "; ")
		if len(d.RemovedHosts) > 0 {
			warnings = append(warnings, fmt.Sprintf("suppressed %d removed-host claim(s): %s", len(d.RemovedHosts), why))
			d.RemovedHosts = nil
		}
		if len(d.WentDark) > 0 {
			warnings = append(warnings, fmt.Sprintf("suppressed %d stopped-resolving claim(s): %s", len(d.WentDark), why))
			d.WentDark = nil
		}
		if len(d.Changes) > 0 {
			warnings = append(warnings, "field changes may reflect different source coverage: "+why)
		}
	}
	// A failed probe makes TLS/header findings disappear without being fixed.
	var probeAssets []string
	if cur != nil {
		for _, a := range cur.Assets {
			if a.Web != nil && a.Web.Error != "" {
				probeAssets = append(probeAssets, a.Name)
			}
		}
	}
	if len(probeAssets) > 0 && len(d.ResolvedFindings) > 0 {
		kept := d.ResolvedFindings[:0]
		for _, f := range d.ResolvedFindings {
			if contains(probeAssets, f.Asset) {
				warnings = append(warnings, "finding "+f.Title+" on "+f.Asset+" was not resolved: the probe failed")
				continue
			}
			kept = append(kept, f)
		}
		d.ResolvedFindings = kept
	}
	return d, warnings
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// BuildObservations aggregates entity appearances across snapshots in time
// order. An entity missing from the newest snapshot is "unknown" when that
// snapshot had collection problems, and "historical" only when it was clean.
func BuildObservations(snaps []*model.Snapshot) []Observation {
	ordered := append([]*model.Snapshot{}, snaps...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i] == nil || ordered[j] == nil {
			return ordered[i] != nil
		}
		return ordered[i].StartedAt.Before(ordered[j].StartedAt)
	})
	byKey := map[string]*Observation{}
	var order []string
	// Count distinct scans, not per-asset appearances: an IP seen at both the
	// apex and www in one snapshot was observed in one scan.
	add := func(typ, value string, s *model.Snapshot, evidence []string, scanIndex int) {
		if value == "" || s == nil {
			return
		}
		key := typ + ":" + strings.ToLower(value)
		o, ok := byKey[key]
		if !ok {
			o = &Observation{Entity: value, Type: typ, FirstSeen: s.StartedAt, Source: "snapshot:" + s.Domain,
				Confidence: "high", lastScan: -1}
			byKey[key] = o
			order = append(order, key)
		}
		if o.lastScan != scanIndex {
			o.Count++
			o.lastScan = scanIndex
		}
		o.LastSeen = s.StartedAt
		o.Hash = hashOf(value, s)
		o.Evidence = unique(append(o.Evidence, evidence...))
	}
	for i, s := range ordered {
		if s == nil {
			continue
		}
		add("domain", s.Domain, s, nil, i)
		for _, a := range s.Assets {
			add("host", a.Name, s, a.Evidence, i)
			for _, ip := range a.DNS.IPs() {
				add("ip", ip, s, a.Evidence, i)
			}
			for _, ip := range a.PassiveIPs {
				add("ip", ip, s, nil, i)
			}
			if a.CT != nil {
				add("certificate", a.CT.LatestIssuer, s, a.Evidence, i)
			}
		}
		if s.Lookalikes != nil {
			for _, c := range s.Lookalikes.Candidates {
				add("lookalike", c.Domain, s, c.Evidence, i)
			}
		}
		if s.Leaks != nil {
			for _, m := range s.Leaks.Matches {
				add("email", m.Subject, s, m.Evidence, i)
			}
		}
	}
	var newest *model.Snapshot
	if len(ordered) > 0 {
		newest = ordered[len(ordered)-1]
	}
	newestSet := map[string]bool{}
	if newest != nil {
		for _, o := range BuildObservationsOf(newest) {
			newestSet[o] = true
		}
	}
	issues := collectionIssues(newest)
	out := make([]Observation, 0, len(order))
	for _, k := range order {
		o := *byKey[k]
		switch {
		case newestSet[k]:
			o.Status = "current"
		case len(issues) > 0:
			o.Status = "unknown" // not seen, but the newest collection was incomplete
		default:
			o.Status = "historical" // clean latest snapshot did not contain it
		}
		out = append(out, o)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Entity < out[j].Entity
	})
	return out
}

// BuildObservationsOf lists entity keys present in one snapshot.
func BuildObservationsOf(s *model.Snapshot) []string {
	if s == nil {
		return nil
	}
	set := map[string]bool{"domain:" + strings.ToLower(s.Domain): true}
	for _, a := range s.Assets {
		set["host:"+strings.ToLower(a.Name)] = true
		for _, ip := range a.DNS.IPs() {
			set["ip:"+strings.ToLower(ip)] = true
		}
		for _, ip := range a.PassiveIPs {
			set["ip:"+strings.ToLower(ip)] = true
		}
		if a.CT != nil {
			set["certificate:"+strings.ToLower(a.CT.LatestIssuer)] = true
		}
	}
	if s.Lookalikes != nil {
		for _, c := range s.Lookalikes.Candidates {
			set["lookalike:"+strings.ToLower(c.Domain)] = true
		}
	}
	if s.Leaks != nil {
		for _, m := range s.Leaks.Matches {
			set["email:"+strings.ToLower(m.Subject)] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

func hashOf(value string, s *model.Snapshot) string {
	sum := sha256.Sum256([]byte(s.Domain + "|" + value))
	return hex.EncodeToString(sum[:])
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// BuildTimeline produces chronological events from consecutive snapshots.
// It uses SafeDiff so a failed probe or source does not create a "removed"
// event. Source event times are not available in the current data model and
// are deliberately left blank rather than fabricated.
func BuildTimeline(snaps []*model.Snapshot) []Event {
	ordered := append([]*model.Snapshot{}, snaps...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i] == nil || ordered[j] == nil {
			return ordered[i] != nil
		}
		return ordered[i].StartedAt.Before(ordered[j].StartedAt)
	})
	var events []Event
	for i, s := range ordered {
		if s == nil {
			continue
		}
		when := s.FinishedAt
		if when.IsZero() {
			when = s.StartedAt
		}
		events = append(events, Event{ID: fmt.Sprintf("T-%03d", len(events)+1), Type: "snapshot",
			Entity: s.Domain, ObservedAt: when, Source: "snapshot",
			Explanation: "A scan was stored" + issueSuffix(collectionIssues(s)) + "."})
		if i == 0 {
			continue
		}
		prev := ordered[i-1]
		d, warnings := SafeDiff(prev, s)
		for _, h := range d.NewHosts {
			events = append(events, Event{ID: fmt.Sprintf("T-%03d", len(events)+1), Type: "host-added",
				Entity: h, NewValue: h, ObservedAt: when, Source: "diff", Explanation: "New host observed in this scan."})
		}
		for _, h := range d.RemovedHosts {
			events = append(events, Event{ID: fmt.Sprintf("T-%03d", len(events)+1), Type: "host-removed",
				Entity: h, OldValue: h, ObservedAt: when, Source: "diff",
				Explanation: "Host absent from a clean latest scan."})
		}
		for _, ch := range d.Changes {
			events = append(events, Event{ID: fmt.Sprintf("T-%03d", len(events)+1), Type: "field-change",
				Entity: ch.Asset, OldValue: strings.Join(ch.Removed, ", ") + ch.Old,
				NewValue: strings.Join(ch.Added, ", ") + ch.New, ObservedAt: when, Source: "diff",
				Explanation: ch.Field + " changed between scans."})
		}
		for _, f := range d.NewFindings {
			events = append(events, Event{ID: fmt.Sprintf("T-%03d", len(events)+1), Type: "finding-added",
				Entity: f.Asset, NewValue: f.Title, ObservedAt: when, Source: "diff", Evidence: f.Evidence,
				Explanation: f.Title + " " + f.Detail})
		}
		for _, f := range d.ResolvedFindings {
			events = append(events, Event{ID: fmt.Sprintf("T-%03d", len(events)+1), Type: "finding-resolved",
				Entity: f.Asset, OldValue: f.Title, ObservedAt: when, Source: "diff", Evidence: f.Evidence,
				Explanation: f.Title + " was not present in the newer scan."})
		}
		for _, w := range warnings {
			events = append(events, Event{ID: fmt.Sprintf("T-%03d", len(events)+1), Type: "collection-warning",
				Entity: s.Domain, ObservedAt: when, Source: "diff", Explanation: w, CollectionIssue: true})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].ObservedAt.Before(events[j].ObservedAt)
	})
	for i := range events {
		events[i].ID = fmt.Sprintf("T-%03d", i+1)
	}
	return events
}

func issueSuffix(issues []string) string {
	if len(issues) == 0 {
		return ""
	}
	return " (collection incomplete: " + strings.Join(issues, "; ") + ")"
}
