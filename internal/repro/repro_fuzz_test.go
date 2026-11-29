package repro

import (
	"encoding/json"
	"testing"

	"osintmap/internal/config"
)

// FuzzManifest exercises manifest parsing and verification with corrupt and
// hostile JSON. Unsupported or modified manifests must never verify.
func FuzzManifest(f *testing.F) {
	seed, _ := json.Marshal(Manifest{Version: ManifestVersion, Format: ManifestFormat,
		IntegrityHash: "x", Target: "example.com"})
	f.Add(seed)
	f.Add([]byte(`{"version":1,"format":"osintmap-investigation-manifest","integrity_hash":"wrong"}`))
	f.Add([]byte(`{"evidence_refs":[{"id":"../../etc/passwd","hash":"x"}]}`))
	f.Add([]byte{0xff, 0xfe})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		var m Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			return
		}
		_ = m.ComputeHash()
		_ = m.VerifyIntegrity()
		res := Verify(m, m.EvidenceRefs, config.Default())
		if res.OK && !m.VerifyIntegrity() {
			t.Fatal("verification passed for an invalid manifest")
		}
	})
}
