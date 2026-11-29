// Package evidence records where every finding came from (source, time,
// SHA-256 of the raw response) and verifies report folders afterwards.
package evidence

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"osintmap/internal/fsutil"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"osintmap/internal/model"
)

const SumsFile = "SHA256SUMS.txt"

// Log is a thread-safe collector of evidence records.
type Log struct {
	mu      sync.Mutex
	items   []model.Evidence
	raw     map[string][]byte
	seq     int
	KeepRaw bool
}

func NewLog() *Log { return &Log{raw: map[string][]byte{}} }

// Seed preloads existing records (when enriching a stored scan) so new IDs
// continue the sequence instead of colliding with old ones.
func (l *Log) Seed(items []model.Evidence) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.items = append(l.items, items...)
	for _, e := range items {
		var n int
		if _, err := fmt.Sscanf(e.ID, "E%d", &n); err == nil && n > l.seq {
			l.seq = n
		}
	}
}

func (l *Log) Add(e model.Evidence) string { return l.AddRaw(e, nil) }

// AddRaw stores the record and, if KeepRaw is set, the raw body too.
func (l *Log) AddRaw(e model.Evidence, body []byte) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.ID = fmt.Sprintf("E%04d", l.seq)
	if e.FetchedAt.IsZero() {
		e.FetchedAt = time.Now().UTC()
	}
	l.items = append(l.items, e)
	if l.KeepRaw && body != nil {
		l.raw[e.ID] = body
	}
	return e.ID
}

// idLess orders E0009 < E0010 < E10000 numerically; a plain string compare put
// E10000 before E9999 once a scan produced more than 9999 records.
func idLess(a, b string) bool {
	var x, y int
	_, ea := fmt.Sscanf(a, "E%d", &x)
	_, eb := fmt.Sscanf(b, "E%d", &y)
	if ea != nil || eb != nil || x == y {
		return a < b
	}
	return x < y
}

func (l *Log) Items() []model.Evidence {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]model.Evidence, len(l.items))
	copy(out, l.items)
	sort.Slice(out, func(i, j int) bool { return idLess(out[i].ID, out[j].ID) })
	return out
}

func (l *Log) Raw() map[string][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string][]byte, len(l.raw))
	for k, v := range l.raw {
		out[k] = v
	}
	return out
}

func Hash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func HashString(s string) string { return Hash([]byte(s)) }

func FileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func listFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel != SumsFile {
			files = append(files, rel)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

// WriteSums hashes every file in dir into SHA256SUMS.txt (sha256sum format,
// so `sha256sum -c SHA256SUMS.txt` also works on Linux).
func WriteSums(dir string) error {
	files, err := listFiles(dir)
	if err != nil {
		return err
	}
	var sb strings.Builder
	for _, rel := range files {
		h, err := FileHash(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		fmt.Fprintf(&sb, "%s  %s\n", h, rel)
	}
	return os.WriteFile(filepath.Join(dir, SumsFile), []byte(sb.String()), fsutil.FileMode)
}

// safeRel accepts only relative, forward-slash paths that stay inside the folder.
func safeRel(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || filepath.IsAbs(name) {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." || seg == "" || strings.Contains(seg, ":") {
			return false
		}
	}
	return true
}

type Result struct {
	OK       []string
	Modified []string
	Missing  []string
	Extra    []string
}

func (r *Result) Clean() bool {
	return len(r.Modified) == 0 && len(r.Missing) == 0 && len(r.Extra) == 0
}

// Verify re-hashes a report folder and compares with SHA256SUMS.txt.
func Verify(dir string) (*Result, error) {
	f, err := os.Open(filepath.Join(dir, SumsFile))
	if err != nil {
		return nil, fmt.Errorf("cannot open %s in %s: %w", SumsFile, dir, err)
	}
	defer f.Close()
	res := &Result{}
	listed := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("malformed line in %s: %q", SumsFile, line)
		}
		want := parts[0]
		name := strings.TrimPrefix(strings.TrimSpace(parts[1]), "*")
		if !safeRel(name) {
			// a tampered manifest must not make us hash files outside the folder
			res.Modified = append(res.Modified, name+" (unsafe path in manifest)")
			continue
		}
		listed[name] = true
		got, err := FileHash(filepath.Join(dir, filepath.FromSlash(name)))
		switch {
		case err != nil:
			res.Missing = append(res.Missing, name)
		case !strings.EqualFold(got, want):
			res.Modified = append(res.Modified, name)
		default:
			res.OK = append(res.OK, name)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	files, err := listFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, rel := range files {
		if !listed[rel] {
			res.Extra = append(res.Extra, rel)
		}
	}
	return res, nil
}
