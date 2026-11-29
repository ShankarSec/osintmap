package diff

import (
	"testing"
	"time"

	"osintmap/internal/model"
)

func snap(assets []model.Asset, apex model.Apex, f []model.Finding) *model.Snapshot {
	return &model.Snapshot{Domain: "example.com", StartedAt: time.Now(), Assets: assets, Apex: apex, Findings: f}
}

func TestScanDiff(t *testing.T) {
	p := snap([]model.Asset{
		{Name: "example.com", Type: "apex", Alive: true, DNS: model.DNSRecords{A: []string{"1.1.1.1"}}},
		{Name: "gone.example.com", Alive: true},
		{Name: "sleepy.example.com", Alive: true},
		{Name: "wake.example.com", Alive: false},
	}, model.Apex{MX: []string{"10 mx1"}, DMARC: "v=DMARC1; p=none"},
		[]model.Finding{{Category: "dns", Asset: "a", Title: "old"}, {Category: "dns", Asset: "a", Title: "keep"}})
	c := snap([]model.Asset{
		{Name: "example.com", Type: "apex", Alive: true, DNS: model.DNSRecords{A: []string{"1.1.1.1", "2.2.2.2"}}},
		{Name: "new.example.com", Alive: true},
		{Name: "sleepy.example.com", Alive: false},
		{Name: "wake.example.com", Alive: true},
	}, model.Apex{MX: []string{"10 mx1", "20 mx2"}, DMARC: "v=DMARC1; p=reject"},
		[]model.Finding{{Category: "dns", Asset: "a", Title: "keep"}, {Category: "dns", Asset: "b", Title: "fresh"}})
	d := Scan(p, c)
	if len(d.NewHosts) != 1 || d.NewHosts[0] != "new.example.com" {
		t.Errorf("new hosts %v", d.NewHosts)
	}
	if len(d.RemovedHosts) != 1 || d.RemovedHosts[0] != "gone.example.com" {
		t.Errorf("removed %v", d.RemovedHosts)
	}
	if len(d.WentDark) != 1 || len(d.WentAlive) != 1 {
		t.Errorf("alive/dark %v %v", d.WentAlive, d.WentDark)
	}
	var ip, mx, dmarc bool
	for _, ch := range d.Changes {
		if ch.Field == "ip addresses" && len(ch.Added) == 1 && ch.Added[0] == "2.2.2.2" {
			ip = true
		}
	}
	for _, ch := range d.ApexChanges {
		if ch.Field == "mail servers (MX)" && ch.Added[0] == "20 mx2" {
			mx = true
		}
		if ch.Field == "DMARC" && ch.New == "v=DMARC1; p=reject" {
			dmarc = true
		}
	}
	if !ip || !mx || !dmarc {
		t.Errorf("changes missing ip=%v mx=%v dmarc=%v: %+v %+v", ip, mx, dmarc, d.Changes, d.ApexChanges)
	}
	if len(d.NewFindings) != 1 || d.NewFindings[0].Title != "fresh" || len(d.ResolvedFindings) != 1 || d.ResolvedFindings[0].Title != "old" {
		t.Errorf("findings new=%v resolved=%v", d.NewFindings, d.ResolvedFindings)
	}
	if d.Total() != 1+1+1+1+1+2+1+1 {
		t.Errorf("total=%d", d.Total())
	}
	if Scan(nil, c).Total() != 0 {
		t.Error("nil prev should give empty diff")
	}
}

func TestLookalikeDiff(t *testing.T) {
	p := &model.LookalikeScan{Candidates: []model.LookalikeCandidate{
		{Domain: "a.com", Registered: true, Level: "low"},
		{Domain: "b.com", Registered: true, Level: "low"},
		{Domain: "c.com", Registered: true, Level: "low"},
	}}
	c := &model.LookalikeScan{Candidates: []model.LookalikeCandidate{
		{Domain: "a.com", Registered: true, Level: "high", MX: []string{"10 mx"}, FreshCert: true},
		{Domain: "b.com", Registered: true, Level: "low"},
		{Domain: "c.com", Registered: false},
		{Domain: "d.com", Registered: true, Level: "medium", Technique: "omission"},
	}}
	d := Lookalike(p, c)
	kinds := map[string]bool{}
	for _, ch := range d.Changes {
		kinds[ch.Domain+":"+ch.Kind] = true
	}
	for _, k := range []string{"a.com:mx-added", "a.com:cert-issued", "a.com:level-up", "c.com:dropped", "d.com:new-registration"} {
		if !kinds[k] {
			t.Errorf("missing %s in %v", k, kinds)
		}
	}
	if kinds["b.com:level-up"] {
		t.Error("b.com unchanged")
	}
}
