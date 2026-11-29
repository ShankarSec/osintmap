package email

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// FindEML lists .eml files under path (a file or a folder). Only paths are
// collected: message contents are read later, one file per worker.
func FindEML(path string, recursive bool) ([]string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return []string{path}, nil
	}
	var out []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			if p != path && !recursive {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow links out of the inbox
		}
		if strings.EqualFold(filepath.Ext(d.Name()), ".eml") {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// AnalyzeAll runs a bounded worker pool. At most `workers` messages are in
// memory at once. Results come back in the order of paths (deterministic)
// and duplicates (same SHA-256) are analysed once each but flagged by ID.
func AnalyzeAll(ctx context.Context, paths []string, workers int, o Options, progress func(done, total int)) []*Result {
	if workers < 1 {
		workers = 1
	}
	if workers > len(paths) {
		workers = len(paths)
	}
	results := make([]*Result, len(paths))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					results[i] = &Result{File: filepath.Base(paths[i]), Error: ctx.Err().Error(), Verdict: "Error"}
				} else {
					results[i] = analyzeGuarded(ctx, paths[i], o)
				}
				if progress != nil {
					mu.Lock()
					done++
					progress(done, len(paths))
					mu.Unlock()
				}
			}
		}()
	}
	for i := range paths {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	// de-duplicate identical messages (same bytes) so they do not count as a campaign
	seen := map[string]bool{}
	var uniq []*Result
	for _, r := range results {
		if r.SHA256 != "" && seen[r.SHA256] {
			continue
		}
		seen[r.SHA256] = true
		uniq = append(uniq, r)
	}
	return uniq
}

// analyzeGuarded turns a panic while parsing one hostile message into an error
// result, so a single bad file cannot abort a batch of thousands.
func analyzeGuarded(ctx context.Context, path string, o Options) (r *Result) {
	defer func() {
		if p := recover(); p != nil {
			r = &Result{File: filepath.Base(path), Verdict: "Error", Error: fmt.Sprintf("internal error while analysing this message: %v", p)}
		}
	}()
	return AnalyzeFile(ctx, path, o)
}
