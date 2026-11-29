package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/config"
	"osintmap/internal/leaks"
	"osintmap/internal/logger"
)

func TestScanWithLeaksProducesRiskAndEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/json/v2"):
			fmt.Fprint(w, `{"employees":3,"users":0,"third_parties":0}`)
		case r.URL.Path == "/comb":
			w.WriteHeader(429) // rate limited: scan must still finish
		default:
			fmt.Fprint(w, `[]`)
		}
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.RateLimitMs, cfg.CacheTTLMin = 0, 0
	cfg.LeakProviders = []string{"hudsonrock", "proxynova", "hibp"}
	now := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	env := Env{Cfg: cfg, Log: logger.NewWriter(logger.Quiet, nil, nil), Resolver: phaseRes{phase: 1},
		Sources: []collect.Source{collect.CrtSh{Base: srv.URL}}, RDAPBase: srv.URL + "/rdap", CrtBase: srv.URL,
		Now: func() time.Time { return now }, LeakBase: leaks.BaseURLs{HudsonRock: srv.URL, ProxyNova: srv.URL}}
	res, err := Run(context.Background(), env, Options{Domain: "example.com", Sources: []string{"crtsh"}, Leaks: true})
	if err != nil {
		t.Fatal(err)
	}
	s := res.Snapshot
	if s.Leaks == nil || len(s.Leaks.Providers) != 3 {
		t.Fatalf("%+v", s.Leaks)
	}
	st := map[string]string{}
	for _, p := range s.Leaks.Providers {
		st[p.Name] = p.Status
	}
	if st["hudsonrock"] != "ok" || st["proxynova"] != "rate-limited" || st["hibp"] != "skipped" {
		t.Fatalf("%v", st)
	}
	found := false
	for _, f := range s.Findings {
		if f.Category == "leaks" && f.Severity == "high" {
			found = true
		}
	}
	if !found || s.Risk == nil || s.Risk.Overall == 0 {
		t.Fatalf("leak finding / risk missing: %+v", s.Risk)
	}
	hasMatchEvidence := false
	for _, e := range s.Evidence {
		if e.Kind == "leak-match" {
			hasMatchEvidence = true
		}
	}
	if !hasMatchEvidence {
		t.Fatal("leak match not in evidence list")
	}
	// opting out: no leaks section and no provider traffic
	res, err = Run(context.Background(), env, Options{Domain: "example.com", Sources: []string{"crtsh"}})
	if err != nil || res.Snapshot.Leaks != nil {
		t.Fatal("leaks ran without --leaks")
	}
}
