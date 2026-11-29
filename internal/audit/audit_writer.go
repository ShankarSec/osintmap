// Package audit implements an append-only, hash-chained audit trail. Each
// entry includes a monotonic sequence number and a SHA-256 link to the
// previous entry. A write is durable (single append + fsync + close) before
// the caller is allowed to complete a state-changing operation.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"osintmap/internal/fsutil"
)

// maxTailBytes bounds how much of the log is read to find the chain tail.
const maxTailBytes = 64 << 10

// Entry is one durable audit record. Hash is computed over every other field
// in a fixed order; PrevHash links the entry to its predecessor.
type Entry struct {
	Seq       uint64 `json:"seq"`
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor"`
	Role      string `json:"role"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Result    string `json:"result"`
	Detail    string `json:"detail"`
	PrevHash  string `json:"prev_hash"`
	Hash      string `json:"hash"`
}

// ComputeHash returns the SHA-256 of the canonical, Hash-free representation
// of e. The same function is used by the writer and the validator.
func ComputeHash(e Entry) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00",
		e.Seq, e.ID, e.Timestamp, e.Actor, e.Role, e.Action, e.Target, e.Result, e.Detail, e.PrevHash)
	return hex.EncodeToString(h.Sum(nil))
}

// Writer serialises and durably appends entries to one JSONL file.
type Writer struct {
	mu   sync.Mutex
	Path string
}

func NewWriter(path string) *Writer { return &Writer{Path: path} }

// Append assigns the next sequence/hash, writes one complete JSONL line with
// fsync, and only then returns nil. Any failure — directory creation, open,
// short write, sync or close — is returned to the caller, which must abort or
// roll back the associated mutation.
func (w *Writer) Append(e *Entry) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e == nil {
		return fmt.Errorf("nil audit entry")
	}
	if err := os.MkdirAll(filepath.Dir(w.Path), fsutil.DirMode); err != nil {
		return fmt.Errorf("audit directory: %w", err)
	}
	seq, prev, err := w.tail()
	if err != nil {
		return err
	}
	e.Seq = seq + 1
	e.PrevHash = prev
	e.Hash = ComputeHash(*e)
	line := append([]byte(nil), mustMarshal(e)...)
	line = append(line, '\n')

	f, err := os.OpenFile(w.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fsutil.FileMode)
	if err != nil {
		return fmt.Errorf("audit open: %w", err)
	}
	n, err := f.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("audit write: %w", err)
	}
	return nil
}

func mustMarshal(e *Entry) []byte {
	b, err := json.Marshal(e)
	if err != nil {
		// Entry contains only strings and an integer; this cannot happen.
		return []byte(`{"seq":0,"id":"AUD-0","timestamp":"","actor":"","role":"","action":"audit.marshal_error","target":"","result":"error","detail":"","prev_hash":"","hash":""}`)
	}
	return b
}

// tail returns the sequence and hash of the last durable entry. Entries from
// older builds carry no hash and are treated as the unchained baseline; they
// are reported as legacy by Validate.
func (w *Writer) tail() (uint64, string, error) {
	f, err := os.Open(w.Path)
	if os.IsNotExist(err) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("audit tail open: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, "", fmt.Errorf("audit tail stat: %w", err)
	}
	if st.Size() == 0 {
		return 0, "", nil
	}
	start := st.Size() - maxTailBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return 0, "", fmt.Errorf("audit tail seek: %w", err)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return 0, "", fmt.Errorf("audit tail read: %w", err)
	}
	lines := strings.Split(string(b), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var last Entry
		if err := json.Unmarshal([]byte(line), &last); err != nil {
			return 0, "", fmt.Errorf("audit tail: malformed entry at end of log")
		}
		return last.Seq, last.Hash, nil
	}
	return 0, "", nil
}

// scanLines is shared by the writer's tail reader and the validator.
func scanLines(r io.Reader, fn func([]byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	return sc.Err()
}
