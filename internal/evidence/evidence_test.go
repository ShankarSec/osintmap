package evidence

import (
	"os"
	"path/filepath"
	"testing"

	"osintmap/internal/model"
)

func TestLogIDsAndRaw(t *testing.T) {
	l := NewLog()
	l.KeepRaw = true
	a := l.AddRaw(model.Evidence{Kind: "http"}, []byte("x"))
	b := l.Add(model.Evidence{Kind: "dns"})
	if a != "E0001" || b != "E0002" {
		t.Fatalf("ids %s %s", a, b)
	}
	if string(l.Raw()["E0001"]) != "x" || len(l.Items()) != 2 {
		t.Fatal("raw/items wrong")
	}
}

func TestSumsAndVerify(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("world"), 0o644)
	if err := WriteSums(dir); err != nil {
		t.Fatal(err)
	}
	r, err := Verify(dir)
	if err != nil || !r.Clean() || len(r.OK) != 2 {
		t.Fatalf("expected clean: %+v %v", r, err)
	}
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("HELLO"), 0o644)
	os.Remove(filepath.Join(dir, "sub", "b.txt"))
	os.WriteFile(filepath.Join(dir, "c.txt"), []byte("new"), 0o644)
	r, _ = Verify(dir)
	if r.Clean() || len(r.Modified) != 1 || len(r.Missing) != 1 || len(r.Extra) != 1 {
		t.Fatalf("tamper not detected: %+v", r)
	}
}

func TestVerifyRejectsPathTraversalInManifest(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(filepath.Dir(dir), "outside-secret.txt")
	os.WriteFile(outside, []byte("secret"), 0o644)
	defer os.Remove(outside)
	h := Hash([]byte("secret"))
	manifest := h + "  ../outside-secret.txt\n" + h + "  /etc/hostname\n"
	os.WriteFile(filepath.Join(dir, SumsFile), []byte(manifest), 0o644)
	res, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Clean() || len(res.Modified) != 2 {
		t.Fatalf("traversal entries must be flagged, got %+v", res)
	}
}
