package scan

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/config"
	"osintmap/internal/evidence"
	"osintmap/internal/logger"
	"osintmap/internal/model"
)

type txtResolver struct {
	txt []string
	err error
}

func (r *txtResolver) LookupHost(context.Context, string) ([]string, error) { return nil, r.err }
func (r *txtResolver) LookupCNAME(context.Context, string) (string, error)  { return "", r.err }
func (r *txtResolver) LookupMX(context.Context, string) ([]*net.MX, error)  { return nil, r.err }
func (r *txtResolver) LookupNS(context.Context, string) ([]*net.NS, error)  { return nil, r.err }
func (r *txtResolver) LookupTXT(context.Context, string) ([]string, error)  { return r.txt, r.err }

func hcSetup(t *testing.T, primary, fallback *txtResolver, dnsServer string) (*collect.DNS, *model.Snapshot) {
	t.Helper()
	old := newFallback
	t.Cleanup(func() { newFallback = old })
	newFallback = func(time.Duration) (collect.Resolver, collect.Resolver) { return fallback, nil }
	d := &collect.DNS{R: primary, Timeout: time.Second, Log: evidence.NewLog()}
	return d, &model.Snapshot{Options: map[string]string{}}
}

var okTXT = &txtResolver{txt: []string{"v=spf1 include:_spf.example -all"}}
var badTXT = &txtResolver{err: errors.New("i/o timeout")}

func run(d *collect.DNS, s *model.Snapshot, server string) {
	checkResolver(context.Background(), config.Config{DNSServer: server, TimeoutSec: 1}, d, s, logger.NewWriter(logger.Quiet, nil, nil))
}

func TestHealthyResolverIsKept(t *testing.T) {
	d, s := hcSetup(t, okTXT, badTXT, "")
	run(d, s, "")
	if d.R != okTXT || s.Options["dns_health"] != "ok" {
		t.Fatalf("%v %v", d.R, s.Options)
	}
}

func TestBrokenSystemResolverFallsBackWhenFallbackWorks(t *testing.T) {
	d, s := hcSetup(t, badTXT, okTXT, "")
	run(d, s, "")
	if d.R != okTXT || s.Options["dns_health"] != "fallback" || s.Options["dns_fallback"] != "1.1.1.1" {
		t.Fatalf("%v %v", d.R, s.Options)
	}
}

func TestUserChosenResolverIsNeverReplaced(t *testing.T) {
	d, s := hcSetup(t, badTXT, okTXT, "10.0.0.53")
	run(d, s, "10.0.0.53")
	if d.R != badTXT || s.Options["dns_health"] != "failed" || s.Options["dns_fallback"] != "" {
		t.Fatalf("explicit dns_server must be kept: %v", s.Options)
	}
}

func TestFailedFallbackKeepsOriginal(t *testing.T) {
	d, s := hcSetup(t, badTXT, badTXT, "")
	run(d, s, "")
	if s.Options["dns_health"] != "failed" || s.Options["dns_fallback"] != "" {
		t.Fatalf("%v", s.Options)
	}
}
