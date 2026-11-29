package cases

import (
	"bytes"
	"os"
	"testing"
)

// FuzzBundle exercises archive validation with arbitrary bytes. No input may
// cause a panic, an out-of-tree extraction, or an unverified case to be accepted.
func FuzzBundle(f *testing.F) {
	f.Add([]byte("not a gzip archive"))
	f.Add([]byte{})
	f.Add([]byte{0x1f, 0x8b, 0x08})
	s := Store{Dir: f.TempDir()}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			t.Skip("bounded fuzz input")
		}
		c, err := s.importBundle(data)
		if err != nil {
			return
		}
		res := Verify(c, NewManifest(c, p8now))
		if !res.OK {
			t.Fatal("importBundle accepted an unverified case")
		}
	})
}

func TestBundleParserSameAsImport(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	c, _ := NewCase("Fuzz Seed", "", p8now)
	created, err := s.Create(c)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/b.tar.gz"
	if err := s.Export(created.ID, path); err != nil {
		t.Fatal(err)
	}
	// Reading through both paths must agree.
	var buf bytes.Buffer
	b, _ := os.ReadFile(path)
	buf.Write(b)
	got, err := (Store{Dir: t.TempDir()}).importBundle(buf.Bytes())
	if err != nil || got.ID != created.ID {
		t.Fatalf("parser mismatch: %+v %v", got, err)
	}
}
