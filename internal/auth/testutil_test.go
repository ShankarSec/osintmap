package auth

import (
	"context"
	"net"
	"sync"
)

// fakeResolver is deterministic and thread-safe so the same instance can be
// shared by race tests.
type fakeResolver struct {
	mu   sync.Mutex
	txt  map[string][]string
	ip   map[string][]net.IP
	mx   map[string][]string
	ptr  map[string][]string
	errs map[string]error
}

func newFake() *fakeResolver {
	return &fakeResolver{
		txt:  map[string][]string{},
		ip:   map[string][]net.IP{},
		mx:   map[string][]string{},
		ptr:  map[string][]string{},
		errs: map[string]error{},
	}
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	return append([]string(nil), f.txt[name]...), nil
}

func (f *fakeResolver) LookupIP(_ context.Context, _, name string) ([]net.IP, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	return append([]net.IP(nil), f.ip[name]...), nil
}

func (f *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	var out []*net.MX
	for _, host := range f.mx[name] {
		out = append(out, &net.MX{Host: host})
	}
	return out, nil
}

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs[addr]; err != nil {
		return nil, err
	}
	return append([]string(nil), f.ptr[addr]...), nil
}

func ip(s string) net.IP { return net.ParseIP(s) }
