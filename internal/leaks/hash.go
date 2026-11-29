package leaks

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
)

// hashing reader: hashes everything read through it (streaming, no buffering).
type hasher struct {
	h hash.Hash
	n int64
}

func sha256New() *hasher { return &hasher{h: sha256.New()} }

func (h *hasher) sum() string { return hex.EncodeToString(h.h.Sum(nil)) }

type tee struct {
	r io.Reader
	h *hasher
}

func newTee(r io.Reader, h *hasher) io.Reader { return &tee{r, h} }

func (t *tee) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.h.h.Write(p[:n])
		t.h.n += int64(n)
	}
	return n, err
}
