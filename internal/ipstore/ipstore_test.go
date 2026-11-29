package ipstore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osintmap/internal/evidence"
	"osintmap/internal/ipintel"
	"osintmap/internal/model"
)

func testObservation() ipintel.Observation {
	return ipintel.Observation{
		IP:             "93.184.216.34",
		Classification: ipintel.Classify("93.184.216.34"),
		PTRStatus:      "no-ptr",
		Source:         "local",
		CollectedAt:    time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC),
		Limitations:    []string{"classification is derived from the address literal"},
	}
}

func TestSaveCreatesCentralBundle(t *testing.T) {
	root := t.TempDir()
	dir, id, err := Save(root, testObservation())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "ip-") {
		t.Fatalf("unexpected scan id %q", id)
	}
	wantRoot := filepath.Join(root, "scans", "ip")
	if filepath.Dir(dir) != wantRoot {
		t.Fatalf("scan stored in %q, want under %q", dir, wantRoot)
	}
	for _, name := range []string{"scan.json", "evidence.json", "scan.txt", evidence.SumsFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s has permissions %o, want 600", name, info.Mode().Perm())
		}
	}

	var scan Scan
	b, err := os.ReadFile(filepath.Join(dir, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &scan); err != nil {
		t.Fatal(err)
	}
	if scan.ID != id || scan.Type != "ip" || scan.Target != "93.184.216.34" {
		t.Fatalf("bad metadata: %+v", scan)
	}
	if scan.Status != "completed" { // PTRStatus no-ptr is a valid result, not an error
		t.Fatalf("unexpected status %q", scan.Status)
	}
	if scan.Version == "" || scan.CreatedAt.IsZero() {
		t.Fatal("missing version or creation time")
	}

	res, err := evidence.Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Clean() {
		t.Fatalf("integrity check not clean: modified=%v missing=%v extra=%v", res.Modified, res.Missing, res.Extra)
	}
}

func TestSaveIsUniqueAndNeverOverwrites(t *testing.T) {
	root := t.TempDir()
	obs := testObservation()
	first, id1, err := Save(root, obs)
	if err != nil {
		t.Fatal(err)
	}
	second, id2, err := Save(root, obs)
	if err != nil {
		t.Fatal(err)
	}
	if first == second || id1 == id2 {
		t.Fatalf("scan folders/IDs collided: %q / %q", first, second)
	}
	// Original bytes must remain byte-for-byte intact.
	b1, _ := os.ReadFile(filepath.Join(first, "scan.json"))
	b2, _ := os.ReadFile(filepath.Join(second, "scan.json"))
	if string(b1) == string(b2) {
		// metadata differs by ID/created_at, so this would indicate an overwrite
		t.Fatal("second save produced identical content (possible overwrite)")
	}
}

func TestSavePreservesFullDigest(t *testing.T) {
	root := t.TempDir()
	obs := testObservation()
	obs.Evidence = []model.Evidence{{ID: "E0001", Kind: "http", Source: "ip-rdap", Target: "https://rdap.org/ip/93.184.216.34",
		Status: "ok", SHA256: strings.Repeat("a", 64), Bytes: 12}}
	dir, _, err := Save(root, obs)
	if err != nil {
		t.Fatal(err)
	}
	var doc evidenceDoc
	b, _ := os.ReadFile(filepath.Join(dir, "evidence.json"))
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Records) != 1 || doc.Records[0].SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("full SHA-256 digest not preserved: %+v", doc.Records)
	}
}

func TestSaveFailsWithoutDataDir(t *testing.T) {
	if _, _, err := Save("", testObservation()); err == nil {
		t.Fatal("empty data directory must be an error")
	}
}
