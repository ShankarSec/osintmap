package campaign

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"osintmap/internal/correlation"
	"osintmap/internal/scoring"
)

func rec(id, sender, subject, hash string, t time.Time) correlation.Record {
	return correlation.Record{
		CaseID: "CASE-" + id, EmailID: id, Sender: sender, Subject: subject,
		Domains: []string{"evil.example"}, IPs: []string{"198.51.100.7"},
		URLs:   []string{"hxxps[:]//phish[.]evil[.]example/login"},
		Hashes: []string{hash}, Attachments: []string{"invoice.docm"}, Time: t,
	}
}

func TestCampaignAccuracy(t *testing.T) {
	now := time.Now().UTC()
	r3 := rec("3", "x@other.example", "Security alert", "hash2", now.Add(time.Hour))
	r3.Attachments, r3.URLs = []string{"report.docx"}, []string{"hxxps[:]//alert[.]other[.]example/x", "hxxps[:]//alert[.]other[.]example/y"}
	r3.Domains, r3.IPs = []string{"other.example"}, []string{"192.0.2.9"}
	r4 := rec("4", "x@other.example", "Security alert", "hash3", now.Add(time.Hour+time.Minute))
	r4.Attachments, r4.URLs = []string{"notice.pdf"}, []string{"hxxps[:]//notice[.]other[.]example/y", "hxxps[:]//notice[.]other[.]example/z"}
	r4.Domains, r4.IPs = []string{"other.example"}, []string{"192.0.2.9"}
	records := []correlation.Record{
		rec("1", "a@evil.example", "Invoice 12345", "hash1", now),
		rec("2", "b@evil.example", "Invoice 67890", "hash1", now.Add(10*time.Minute)),
		r3, r4,
	}
	campaigns := (Engine{}).Detect(records)
	if len(campaigns) != 2 {
		t.Fatalf("expected 2 campaigns, got %d: %+v", len(campaigns), campaigns)
	}
	for _, c := range campaigns {
		if c.ID == "" || c.Name == "" || c.Confidence == "" || len(c.Evidence) == 0 {
			t.Fatalf("incomplete campaign: %+v", c)
		}
		if len(c.AffectedCases) == 0 || len(c.Members) < 2 || len(c.Timeline) < 2 {
			t.Fatalf("campaign missing output fields: %+v", c)
		}
		if c.LastSeen.Before(c.FirstSeen) {
			t.Fatal("timeline inverted")
		}
		if len(c.SharedInfrastructure) == 0 || len(c.SharedIndicators) == 0 {
			t.Fatal("no shared infrastructure or indicators")
		}
	}
	if campaigns[0].Confidence != "high" {
		t.Fatalf("hash-linked campaign should be high confidence: %+v", campaigns[0])
	}
	a := Assess(campaigns, scoring.Subject{Kind: "campaigns", ID: "run"})
	if a == nil || len(a.Factors) == 0 {
		t.Fatal("no shared-scoring factors")
	}
}

func TestFalsePositiveReduction(t *testing.T) {
	now := time.Now().UTC()
	// Only one weak key in common (time bucket): no campaign should form.
	r1 := rec("1", "a@one.example", "Subject one", "h1", now)
	r1.Domains, r1.IPs = []string{"one.example"}, []string{"192.0.2.1"}
	r2 := rec("2", "b@two.example", "Subject two", "h2", now.Add(time.Hour))
	r2.Attachments, r2.Domains, r2.IPs = []string{"other.zip"}, []string{"two.example"}, []string{"192.0.2.2"}
	r2.URLs = []string{"hxxps[:]//two[.]example/a", "hxxps[:]//two[.]example/b"}
	records := []correlation.Record{r1, r2}
	if got := (Engine{}).Detect(records); len(got) != 0 {
		t.Fatalf("single weak key must not cluster, got %+v", got)
	}
}

func TestClusterStability(t *testing.T) {
	now := time.Now().UTC()
	base := []correlation.Record{
		rec("1", "a@evil.example", "Invoice 1", "h", now),
		rec("2", "b@evil.example", "Invoice 2", "h", now.Add(time.Minute)),
		rec("3", "c@evil.example", "Invoice 3", "h", now.Add(2*time.Minute)),
	}
	want := (Engine{}).Detect(base)[0].ID
	r := rand.New(rand.NewSource(42))
	for i := 0; i < 20; i++ {
		shuffled := append([]correlation.Record(nil), base...)
		r.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		got := (Engine{}).Detect(shuffled)
		if len(got) != 1 || got[0].ID != want {
			t.Fatalf("unstable cluster: %+v", got)
		}
	}
}

func TestLargeDataset(t *testing.T) {
	var records []correlation.Record
	now := time.Now().UTC()
	for i := 0; i < 900; i++ {
		records = append(records, rec(fmt.Sprint(i), fmt.Sprintf("u%d@evil.example", i%7), fmt.Sprintf("Invoice %d", i), fmt.Sprintf("h%d", i%13), now.Add(time.Duration(i)*time.Minute)))
	}
	start := time.Now()
	campaigns := (Engine{}).Detect(records)
	if time.Since(start) > 15*time.Second {
		t.Fatal("clustering too slow")
	}
	if len(campaigns) == 0 {
		t.Fatal("no campaigns")
	}
	_ = Assess(campaigns, scoring.Subject{})
}

func BenchmarkDetect(b *testing.B) {
	var records []correlation.Record
	now := time.Now().UTC()
	for i := 0; i < 200; i++ {
		records = append(records, rec(fmt.Sprint(i), "a@evil.example", "Invoice", "h", now))
	}
	e := Engine{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Detect(records)
	}
}
