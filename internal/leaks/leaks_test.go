package leaks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/evidence"
	"osintmap/internal/model"
)

const secretPW = "Sup3rS3cretPW"

func newHTTP(ev *evidence.Log) *collect.HTTP {
	h := collect.NewHTTP(5*time.Second, "test", 0, nil, ev)
	h.Backoff = time.Millisecond
	return h
}

func mock(t *testing.T) (*httptest.Server, *int32) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/json/v2/osint-tools/search-by-domain", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		fmt.Fprint(w, `{"total":12,"employees":3,"users":"9","third_parties":0}`)
	})
	mux.HandleFunc("/comb", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if !strings.HasPrefix(r.URL.Query().Get("query"), "@example.com") {
			t.Errorf("bad query %q", r.URL.RawQuery)
		}
		json.NewEncoder(w).Encode(map[string]any{"count": 250, "lines": []string{
			"alice@example.com:" + secretPW, "bob@mail.example.com:" + secretPW, "eve@other.test:" + secretPW, "garbage"}})
	})
	mux.HandleFunc("/api/v3/breacheddomain/example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("hibp-api-key") != "k" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"alice":["Adobe","LinkedIn"]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits
}

func target() Target {
	return Target{Domain: "example.com", Hosts: []string{"example.com", "mail.example.com", "vpn.example.com"}}
}

func TestAllProvidersAndCorrelation(t *testing.T) {
	srv, _ := mock(t)
	ev := evidence.NewLog()
	ev.KeepRaw = true
	h := newHTTP(ev)
	provs, err := NewProviders(nil, h, ev, "k", filepath.Join("..", "..", "testdata", "leaks", "breach-list.txt"),
		BaseURLs{HudsonRock: srv.URL, ProxyNova: srv.URL, HIBP: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Providers: provs, Evidence: ev}
	rep := r.Run(context.Background(), target())
	if len(rep.Providers) != 4 {
		t.Fatalf("%+v", rep.Providers)
	}
	for _, p := range rep.Providers {
		if p.Status != "ok" {
			t.Fatalf("provider %s: %s %s", p.Name, p.Status, p.Error)
		}
	}
	// bob@mail.example.com must be attached to the discovered host mail.example.com
	var bobAsset string
	hr := 0
	for _, m := range rep.Matches {
		if m.Subject == "bob@mail.example.com" && bobAsset == "" {
			bobAsset = m.Asset
		}
		if m.Provider == "hudsonrock" && m.Severity == model.SevHigh && m.Count == 3 {
			hr++
		}
		if m.Subject == "eve@other.test" || m.Subject == "carol@unrelated.test" {
			t.Fatalf("foreign address matched: %+v", m)
		}
	}
	if bobAsset != "mail.example.com" || hr != 1 {
		t.Fatalf("correlation failed: bob=%s hr=%d", bobAsset, hr)
	}
	// secrets must be nowhere: not in the report, not in evidence, not in raw bodies
	blob, _ := json.Marshal(rep)
	eb, _ := json.Marshal(ev.Items())
	if strings.Contains(string(blob)+string(eb), secretPW) || strings.Contains(string(blob), "Winter2024") || strings.Contains(string(blob), "hunter2") {
		t.Fatal("password leaked into report/evidence")
	}
	for id, raw := range ev.Raw() {
		if strings.Contains(string(raw), secretPW) {
			t.Fatalf("raw body %s kept a password", id)
		}
	}
	if len(ev.Items()) < 4 {
		t.Fatal("every provider must leave evidence")
	}
	// local list: vpn host listed, hash recorded
	foundVPN, foundFile := false, false
	for _, m := range rep.Matches {
		if m.Provider == "local" && m.Subject == "vpn.example.com" && m.Asset == "vpn.example.com" {
			foundVPN = true
		}
	}
	for _, e := range ev.Items() {
		if e.Kind == "file" && len(e.SHA256) == 64 {
			foundFile = true
		}
	}
	if !foundVPN || !foundFile {
		t.Fatal("local provider incomplete")
	}
	lm := 0
	for _, e := range ev.Items() {
		if e.Kind == "leak-match" && len(e.SHA256) == 64 {
			lm++
		}
	}
	if lm != len(rep.Matches) || lm == 0 {
		t.Fatalf("matches in evidence: %d of %d", lm, len(rep.Matches))
	}
	fs := Findings(rep)
	if len(fs) == 0 || fs[0].Category != "leaks" {
		t.Fatalf("findings: %+v", fs)
	}
}

func TestRateLimitFallbackKeepsOtherProviders(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if strings.HasPrefix(r.URL.Path, "/comb") {
			w.WriteHeader(429)
			return
		}
		fmt.Fprint(w, `{"employees":2}`)
	}))
	defer srv.Close()
	ev := evidence.NewLog()
	h := newHTTP(ev)
	r := &Runner{Providers: []Provider{ProxyNova{HTTP: h, Base: srv.URL}, HudsonRock{HTTP: h, Base: srv.URL}, HIBP{HTTP: h}}, Evidence: ev}
	rep := r.Run(context.Background(), target())
	st := map[string]string{}
	for _, p := range rep.Providers {
		st[p.Name] = p.Status
	}
	if st["proxynova"] != "rate-limited" || st["hudsonrock"] != "ok" || st["hibp"] != "skipped" {
		t.Fatalf("%v", st)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("429 must not be retried: %d calls", calls)
	}
	if len(rep.Matches) != 1 {
		t.Fatalf("%+v", rep.Matches)
	}
}

func TestProviderErrorIsGraceful(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>not json") }))
	defer srv.Close()
	ev := evidence.NewLog()
	r := &Runner{Providers: []Provider{HudsonRock{HTTP: newHTTP(ev), Base: srv.URL}}, Evidence: ev}
	rep := r.Run(context.Background(), target())
	if rep.Providers[0].Status != "error" || len(rep.Matches) != 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestCacheAvoidsSecondRequest(t *testing.T) {
	srv, hits := mock(t)
	ev := evidence.NewLog()
	dir := t.TempDir()
	mk := func() *Runner {
		return &Runner{Providers: []Provider{HudsonRock{HTTP: newHTTP(ev), Base: srv.URL}}, CacheDir: dir, CacheTTL: time.Hour, Evidence: ev}
	}
	a := mk().Run(context.Background(), target())
	b := mk().Run(context.Background(), target())
	if *hits != 1 || !b.Providers[0].Cached || len(a.Matches) != len(b.Matches) {
		t.Fatalf("hits=%d %+v", *hits, b.Providers)
	}
	// expired cache -> refetch
	r := mk()
	r.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	r.Run(context.Background(), target())
	if *hits != 2 {
		t.Fatalf("hits=%d", *hits)
	}
}

func TestHIBPFallsBackToPerAccount(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v3/breacheddomain/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })
	mux.HandleFunc("/api/v3/breachedaccount/alice@example.com", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"Name":"Adobe"}]`)
	})
	mux.HandleFunc("/api/v3/breachedaccount/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ev := evidence.NewLog()
	tg := target()
	tg.Emails = []string{"alice@example.com", "nobody@example.com"}
	res, err := HIBP{HTTP: newHTTP(ev), Key: "k", Base: srv.URL}.Query(context.Background(), tg)
	if err != nil || len(res.Matches) != 1 || res.Matches[0].Subject != "alice@example.com" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestLocalProviderSkippedWithoutPathAndTolerant(t *testing.T) {
	if _, err := (Local{}).Query(context.Background(), target()); err != ErrSkipped {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "l.txt")
	os.WriteFile(p, []byte("\xff\xfe weird\n\nUPPER@EXAMPLE.COM\n"+strings.Repeat("x", 200000)+"\n"), 0o644)
	res, err := Local{Path: p}.Query(context.Background(), target())
	if err != nil && !strings.Contains(err.Error(), "token too long") {
		t.Fatal(err)
	}
	_ = res
}

func TestBuildTargetFromDMARC(t *testing.T) {
	s := &model.Snapshot{Domain: "example.com", Assets: []model.Asset{{Name: "example.com"}},
		Apex: model.Apex{DMARC: "v=DMARC1; p=none; rua=mailto:dmarc@example.com,mailto:x@vendor.test!10m; ruf=mailto:forensic@example.com"}}
	tg := BuildTarget(s, []string{"Admin@Example.com", "not an email"})
	if strings.Join(tg.Emails, ",") != "admin@example.com,dmarc@example.com,forensic@example.com" {
		t.Fatalf("%v", tg.Emails)
	}
}

func TestUnknownProvider(t *testing.T) {
	if _, err := NewProviders([]string{"nope"}, nil, nil, "", "", BaseURLs{}); err == nil {
		t.Fatal("expected error")
	}
}
