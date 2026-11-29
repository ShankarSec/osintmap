package config

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoad exercises the strict JSON decoder and brand-profile validator with
// hostile configuration bytes. Bounded so a fuzzing run cannot exhaust disk.
func FuzzLoad(f *testing.F) {
	for _, s := range []string{
		`{}`,
		`{"brand_profiles":[{"id":"acme","name":"Acme","official_domains":["acme.example"]}]}`,
		`{"workers":999999999,"unknown":1}`,
		`{"brand_profiles":[{"id":"bad id","name":"x"}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			t.Skip()
		}
		p := filepath.Join(t.TempDir(), "osintmap.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := Load(p)
		if err == nil {
			if cfg.Workers < 1 || cfg.Workers > 200 {
				t.Fatalf("unclamped workers: %d", cfg.Workers)
			}
			if cfg.UIPort < 1 || cfg.UIPort > 65535 {
				t.Fatalf("unclamped UI port: %d", cfg.UIPort)
			}
		}
	})
}

func BenchmarkLoad(b *testing.B) {
	body := []byte(`{"brand_profiles":[{"id":"acme","name":"Acme","official_domains":["acme.example","acme.co.uk"]}]}`)
	p := filepath.Join(b.TempDir(), "osintmap.json")
	if err := os.WriteFile(p, body, 0o600); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = Load(p)
	}
}
