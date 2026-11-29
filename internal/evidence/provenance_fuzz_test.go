package evidence

import (
	"encoding/json"
	"testing"
	"time"
)

// FuzzDecodeExport exercises the evidence import parser with arbitrary bytes.
// Malformed, corrupted and hostile inputs must be rejected without panicking.
func FuzzDecodeExport(f *testing.F) {
	valid := ExportFile{Format: ProvenanceFormat, Version: ProvenanceVersion,
		GeneratedAt: pbase, Manifest: BuildManifest(nil, pbase), Items: nil}
	seed, _ := json.Marshal(valid)
	f.Add(seed)
	f.Add([]byte(`{"format":"osintmap-evidence-provenance","version":1}`))
	f.Add([]byte(`{"format":"x","version":999,"items":[{"id":"E0001"}]}`))
	f.Add([]byte(`{"items":[{"id":"E0001","integrity_hash":"nope","parent_ids":["../../etc/passwd"]}]}`))
	f.Add([]byte{0xff, 0xfe, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		if int64(len(data)) > MaxExportBytes {
			t.Skip("bounded fuzz input")
		}
		items, man, err := decodeExport(data)
		if err != nil {
			if items != nil || man.Hash != "" {
				t.Fatal("failed decode returned partial data")
			}
			return
		}
		for _, p := range items {
			if !p.VerifyIntegrity() {
				t.Fatalf("accepted record with bad hash: %s", p.ID)
			}
			if p.CollectedAt.After(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Fatal("implausible timestamp accepted")
			}
		}
	})
}

// FuzzMergeLineage exercises lineage construction with arbitrary parent graphs.
func FuzzMergeLineage(f *testing.F) {
	f.Add("E0001|F0001", "F0001|E0001")
	f.Add("E0001|", "|E0001")
	f.Add("A|B|B|C|C|A", "")
	f.Fuzz(func(t *testing.T, edgesA, edgesB string) {
		var items []Provenance
		for _, spec := range []string{edgesA, edgesB} {
			if len(spec) > 4096 {
				return
			}
			if spec == "" {
				continue
			}
			for _, pair := range splitPairs(spec) {
				parts := splitPair(pair)
				if len(parts) != 2 {
					continue
				}
				items = append(items, Provenance{ID: parts[0], ParentIDs: []string{parts[1]},
					IntegrityHash: HashString(parts[0])})
			}
		}
		lin := BuildLineage(items)
		// Every reported cycle must be non-empty and traversal must terminate.
		for _, c := range lin.Cycles {
			if len(c) == 0 {
				t.Fatal("empty cycle reported")
			}
			_ = lin.Ancestors(c[0])
			_ = lin.Descendants(c[0])
		}
	})
}

func splitPairs(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ';' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}

func splitPair(s string) []string {
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			return []string{s[:i], s[i+1:]}
		}
	}
	return nil
}
