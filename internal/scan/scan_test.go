package scan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/config"
	"osintmap/internal/logger"
)

type fakeRes struct{}

func nf(n string) error { return &net.DNSError{IsNotFound: true, Name: n} }

var hosts = map[string][]string{
	"example.com":     {"93.184.216.34"},
	"www.example.com": {"93.184.216.34"},
	"api.example.com": {"10.0.0.5"},
}

func (fakeRes) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := hosts[h]; ok {
		return v, nil
	}
	return nil, nf(h)
}
func (fakeRes) LookupCNAME(_ context.Context, h string) (string, error) {
	if h == "shop.example.com" {
		return "old-shop.herokuapp.com.", nil
	}
	return h + ".", nil
}
func (fakeRes) LookupMX(_ context.Context, h string) ([]*net.MX, error) {
	if h == "example.com" {
		return []*net.MX{{Host: "aspmx.l.google.com.", Pref: 1}}, nil
	}
	return nil, nf(h)
}
func (fakeRes) LookupNS(_ context.Context, h string) ([]*net.NS, error) {
	if h == "example.com" {
		return []*net.NS{{Host: "ns1.example.net."}, {Host: "ns2.example.net."}}, nil
	}
	return nil, nf(h)
}
func (fakeRes) LookupTXT(_ context.Context, h string) ([]string, error) {
	if h == "example.com" {
		return []string{"v=spf1 include:_spf.google.com ~all"}, nil
	}
	return nil, nf(h)
}

func TestEndToEndOffline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.RawQuery, "output=json") && strings.HasPrefix(r.URL.Path, "/") && r.Host != "":
			if strings.Contains(r.URL.Path, "rdap") {
				break
			}
			fmt.Fprint(w, `[{"issuer_name":"R3","common_name":"www.example.com","name_value":"www.example.com\napi.example.com\nshop.example.com\nghost.example.com","not_before":"2026-10-01T00:00:00","not_after":"2027-01-01T00:00:00"}]`)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/rdap/") {
			fmt.Fprint(w, `{"events":[{"eventAction":"expiration","eventDate":"2026-11-05T00:00:00Z"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Reg Inc"]]]}]}`)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.RateLimitMs = 0
	cfg.Workers = 4
	env := Env{
		Cfg: cfg, Log: logger.NewWriter(logger.Quiet, nil, nil), Resolver: fakeRes{},
		Sources:  []collect.Source{collect.CrtSh{Base: srv.URL}},
		RDAPBase: srv.URL + "/rdap",
		CrtBase:  srv.URL,
		Now:      func() time.Time { return time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC) },
	}
	res, err := Run(context.Background(), env, Options{Domain: "example.com", Sources: []string{"crtsh"}, Lookalikes: true, LookalikeMax: 30})
	if err != nil {
		t.Fatal(err)
	}
	s := res.Snapshot
	if len(s.Assets) != 5 || s.Assets[0].Name != "example.com" || s.Assets[0].Type != "apex" {
		t.Fatalf("assets: %d first=%s", len(s.Assets), s.Assets[0].Name)
	}
	alive := 0
	byName := map[string]int{}
	for i, a := range s.Assets {
		byName[a.Name] = i
		if a.Alive {
			alive++
		}
	}
	if alive != 3 {
		t.Errorf("alive=%d", alive)
	}
	shop := s.Assets[byName["shop.example.com"]]
	if shop.Alive || shop.DNS.CNAME != "old-shop.herokuapp.com" || len(shop.Hints) != 1 {
		t.Errorf("shop: %+v", shop)
	}
	if s.Apex.RDAP == nil || s.Apex.RDAP.Registrar != "Reg Inc" || len(s.Apex.NS) != 2 || len(s.Apex.SPF) != 1 {
		t.Errorf("apex: %+v", s.Apex)
	}
	var takeover, dmarc, expiry bool
	for _, f := range s.Findings {
		if f.Category == "takeover" && f.Severity == "high" {
			t.Errorf("Heroku NXDOMAIN must not be High (BUG-002): %+v", f)
		}
		if f.Category == "takeover" && f.Severity == "low" && strings.Contains(f.Title, "Heroku") {
			takeover = true
		}
		if strings.Contains(f.Title, "No DMARC") {
			dmarc = true
		}
		if strings.Contains(f.Title, "Domain expires in") {
			expiry = true
		}
	}
	if !takeover || !dmarc || !expiry {
		t.Errorf("findings missing takeover=%v dmarc=%v expiry=%v: %+v", takeover, dmarc, expiry, s.Findings)
	}
	if len(s.Evidence) < 8 {
		t.Errorf("evidence only %d", len(s.Evidence))
	}
	for _, a := range s.Assets {
		if len(a.Evidence) == 0 {
			t.Errorf("%s has no evidence", a.Name)
		}
	}
	if s.Lookalikes == nil || s.Lookalikes.Generated == 0 {
		t.Error("lookalikes missing")
	}
	if s.Sources[0].Count != 4 || s.Sources[0].Error != "" {
		t.Errorf("source result: %+v", s.Sources[0])
	}
}

func TestAllSourcesFailStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer srv.Close()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.RateLimitMs = 0
	res, err := Run(context.Background(), Env{Cfg: cfg, Log: logger.NewWriter(logger.Quiet, nil, nil), Resolver: fakeRes{},
		Sources: []collect.Source{collect.CrtSh{Base: srv.URL}}, RDAPBase: srv.URL}, Options{Domain: "example.com", Sources: []string{"crtsh"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Snapshot.Assets) != 1 || res.Snapshot.Sources[0].Error == "" {
		t.Fatalf("expected only apex and a recorded error: %+v", res.Snapshot.Sources)
	}
}
