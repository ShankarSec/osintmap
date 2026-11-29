package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"osintmap/internal/correlate"
	"osintmap/internal/fsutil"
	"path/filepath"
	"strings"
	"time"

	domainpkg "osintmap/internal/domain"
	"osintmap/internal/evidence"
	"osintmap/internal/graph"
	"osintmap/internal/score"
)

// NewFolder creates reports/<domain>/<YYYY-MM-DD_HHMM>[suffix], adding -2, -3
// ... if a folder for that minute already exists (nothing is overwritten).
func NewFolder(reportsDir, domain string, t time.Time, suffix string) (string, error) {
	base := filepath.Join(reportsDir, domainpkg.SafeDirName(domain), t.Format("2006-01-02_1504")+suffix)
	dir := base
	for n := 2; ; n++ {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			break
		}
		dir = fmt.Sprintf("%s-%d", base, n)
	}
	return dir, os.MkdirAll(dir, fsutil.DirMode)
}

// ParseFormats turns "txt,html,pdf" / "all" into a clean list. The second
// result (formats that are recognised but not available) is always empty now
// that PDF is built in; it is kept so callers need no change.
func ParseFormats(spec string) (formats []string, unsupported []string, err error) {
	seen := map[string]bool{}
	for _, f := range strings.Split(strings.ToLower(spec), ",") {
		f = strings.TrimSpace(f)
		switch f {
		case "":
		case "all":
			for _, x := range []string{"txt", "html", "pdf"} {
				if !seen[x] {
					seen[x] = true
					formats = append(formats, x)
				}
			}
		case "txt", "html", "pdf":
			if !seen[f] {
				seen[f] = true
				formats = append(formats, f)
			}
		default:
			return nil, nil, fmt.Errorf("unknown report format %q (use txt, html, pdf or all)", f)
		}
	}
	if len(formats) == 0 && len(unsupported) == 0 {
		return nil, nil, fmt.Errorf("no report format given")
	}
	return formats, unsupported, nil
}

func writeFile(dir, name string, fn func(*bytes.Buffer) error) error {
	var buf bytes.Buffer
	if err := fn(&buf); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return os.WriteFile(filepath.Join(dir, name), buf.Bytes(), fsutil.FileMode)
}

func writeJSONFile(dir, name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), b, fsutil.FileMode)
}

// Write renders everything into dir and finishes with SHA256SUMS.txt.
// It returns the names of the main report files.
func Write(dir string, d *Data, formats []string, raw map[string][]byte) ([]string, error) {
	d.Folder = dir
	if d.Generated.IsZero() {
		d.Generated = time.Now()
	}
	if d.Snapshot != nil && d.Snapshot.Risk == nil {
		d.Snapshot.Risk = score.Compute(d.Snapshot) // snapshots from Stages 1-5 carry no scores
	}
	if d.Snapshot != nil && d.Snapshot.Correlations == nil {
		d.Snapshot.Correlations = correlate.Run(d.Snapshot) // snapshots before 0.11 carry none
	}
	var written []string
	for _, f := range formats {
		var err error
		switch f {
		case "txt":
			name := reportName(d, "txt")
			err = writeFile(dir, name, func(b *bytes.Buffer) error { return RenderTXT(b, d) })
			written = append(written, name)
		case "html":
			name := reportName(d, "html")
			err = writeFile(dir, name, func(b *bytes.Buffer) error { return RenderHTML(b, d) })
			written = append(written, name)
		case "pdf":
			name := reportName(d, "pdf")
			err = os.WriteFile(filepath.Join(dir, name), RenderPDF(d), fsutil.FileMode)
			written = append(written, name)
		}
		if err != nil {
			return written, err
		}
	}
	if s := d.Snapshot; s != nil {
		if err := writeFile(dir, "assets.csv", func(b *bytes.Buffer) error { return AssetsCSV(b, s) }); err != nil {
			return written, err
		}
		if err := writeFile(dir, "findings.csv", func(b *bytes.Buffer) error { return FindingsCSV(b, s) }); err != nil {
			return written, err
		}
		g := graph.Build(s)
		gj, err := g.JSON()
		if err != nil {
			return written, err
		}
		if err := os.WriteFile(filepath.Join(dir, "graph.json"), gj, fsutil.FileMode); err != nil {
			return written, err
		}
		if err := os.WriteFile(filepath.Join(dir, "graph.dot"), []byte(g.DOT()), fsutil.FileMode); err != nil {
			return written, err
		}
		if err := writeJSONFile(dir, "evidence.json", s.Evidence); err != nil {
			return written, err
		}
		if err := writeJSONFile(dir, "snapshot.json", s); err != nil {
			return written, err
		}
	} else if d.Lookalike != nil {
		if err := writeJSONFile(dir, "evidence.json", d.Lookalike.Evidence); err != nil {
			return written, err
		}
	}
	if d.Lookalike != nil {
		if err := writeFile(dir, "lookalikes.csv", func(b *bytes.Buffer) error { return LookalikesCSV(b, d.Lookalike) }); err != nil {
			return written, err
		}
		if d.Snapshot == nil {
			if err := writeJSONFile(dir, "lookalike.json", d.Lookalike); err != nil {
				return written, err
			}
		}
	}
	if d.Diff != nil {
		if err := writeJSONFile(dir, "diff.json", d.Diff); err != nil {
			return written, err
		}
	}
	if d.LookalikeDiff != nil {
		if err := writeJSONFile(dir, "lookalike-diff.json", d.LookalikeDiff); err != nil {
			return written, err
		}
	}
	if err := writeIntelJSON(dir, d); err != nil {
		return written, err
	}
	if len(raw) > 0 {
		rd := filepath.Join(dir, "raw")
		if err := os.MkdirAll(rd, fsutil.DirMode); err != nil {
			return written, err
		}
		for id, body := range raw {
			if err := os.WriteFile(filepath.Join(rd, id+".bin"), body, fsutil.FileMode); err != nil {
				return written, err
			}
		}
	}
	if err := evidence.WriteSums(dir); err != nil {
		return written, err
	}
	return written, nil
}

func reportName(d *Data, ext string) string {
	switch d.Kind {
	case "lookalike":
		return "lookalike-report." + ext
	case "diff":
		return "diff-report." + ext
	}
	return "report." + ext
}
