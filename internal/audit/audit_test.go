package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedEngine(path string) *Engine {
	e := New(path)
	e.Now = func() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC) }
	return e
}

func TestWriterAndChainValidator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence", "audit-log.jsonl")
	e := fixedEngine(path)
	for _, action := range []string{"note.create", "finding.update", "export.create"} {
		if err := e.Record(context.Background(), action, "x", "success", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := Validate(path)
	if err != nil || !rep.Valid || rep.Entries != 3 || rep.Legacy != 0 {
		t.Fatalf("%+v %v", rep, err)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines=%d", len(lines))
	}
	if !strings.Contains(lines[0], `"seq":1`) || !strings.Contains(lines[2], `"seq":3`) {
		t.Fatal("sequence numbers missing")
	}
	if strings.Contains(lines[0], `"prev_hash":""`) == false {
		t.Fatal("first entry must have empty prev_hash")
	}
}

func TestTamperDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	e := fixedEngine(path)
	_ = e.Record(context.Background(), "note.create", "a", "success", "original")
	_ = e.Record(context.Background(), "note.create", "b", "success", "second")
	b, _ := os.ReadFile(path)
	s := strings.Replace(string(b), "original", "tampered", 1)
	if s == string(b) {
		t.Fatal("replacement failed")
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ := Validate(path)
	if rep.Valid || rep.Reason != "entry hash mismatch" || rep.BrokenAt != 1 {
		t.Fatalf("tamper not detected: %+v", rep)
	}
}

func TestSequenceGapDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	e := fixedEngine(path)
	for i := 0; i < 3; i++ {
		_ = e.Record(context.Background(), "x", "t", "success", "d")
	}
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ := Validate(path)
	if rep.Valid || rep.Reason != "sequence gap" || rep.BrokenAt != 2 {
		t.Fatalf("gap not detected: %+v", rep)
	}
}

func TestLegacyEntriesRemainVerifiable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	legacy := `{"id":"AUD-old","timestamp":"2025-01-01T00:00:00Z","user":"local-operator","role":"Administrator","action":"old.action","target":"x","result":"success","detail":"legacy"}` + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	e := fixedEngine(path)
	if err := e.Record(context.Background(), "note.create", "a", "success", "new"); err != nil {
		t.Fatal(err)
	}
	rep, err := Validate(path)
	if err != nil || !rep.Valid || rep.Legacy != 1 || rep.Entries != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestUnwritableDestinationReturnsError(t *testing.T) {
	root := t.TempDir()
	blocker := filepath.Join(root, "evidence")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := fixedEngine(filepath.Join(blocker, "audit-log.jsonl"))
	if err := e.Record(context.Background(), "note.create", "a", "success", "d"); err == nil {
		t.Fatal("unwritable audit destination returned success")
	}
}

func TestProbeWritesDurableEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	e := fixedEngine(path)
	if err := e.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	rep, _ := Validate(path)
	if !rep.Valid || rep.Entries != 1 {
		t.Fatalf("%+v", rep)
	}
}
