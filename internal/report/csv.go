package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"osintmap/internal/defang"
	"osintmap/internal/textsafe"
	"strings"

	"osintmap/internal/model"
)

// CSVSafe neutralises spreadsheet formula injection for exported values.
// A leading apostrophe is added when the first meaningful character is one of
// = + - @ (or a control character after leading whitespace). This is applied
// only to the export representation: stored evidence is never modified.
func CSVSafe(s string) string {
	s = textsafe.Clean(s)
	meaningful := strings.TrimLeft(s, " \t\r\n\v\f\u00a0")
	if meaningful == "" {
		return s
	}
	if strings.ContainsRune("=+-@", rune(meaningful[0])) || strings.ContainsRune("\t\r\n\v\f", rune(meaningful[0])) {
		return "'" + s
	}
	return s
}

func csvSafe(s string) string { return CSVSafe(s) }

func writeCSV(w io.Writer, header []string, rows [][]string) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, r := range rows {
		for i := range r {
			r[i] = csvSafe(r[i])
		}
		if err := cw.Write(r); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func AssetsCSV(w io.Writer, s *model.Snapshot) error {
	var rows [][]string
	for _, a := range s.Assets {
		r := []string{a.Name, a.Type, fmt.Sprint(a.Alive), strings.Join(a.DNS.IPs(), " "), a.DNS.CNAME,
			strings.Join(a.Hints, "; "), "", "", "", strings.Join(a.Sources, "; "), "", "", "", "", fmt.Sprint(a.WildcardMatch), strings.Join(a.PassiveIPs, " ")}
		if a.CT != nil {
			r[6], r[7] = fdate(a.CT.FirstSeen), fmt.Sprint(a.CT.CertCount)
			r[8] = fdate(a.CT.LatestNotAfter)
		}
		if a.Web != nil {
			r[10], r[11], r[12] = fmt.Sprint(a.Web.Status), a.Web.Server, a.Web.Title
			r[13] = strings.Join(a.Web.Tech, "; ")
		}
		rows = append(rows, r)
	}
	return writeCSV(w, []string{"host", "type", "alive", "ips", "cname", "provider_hints", "ct_first_seen", "ct_cert_count",
		"ct_latest_cert_expiry", "sources", "http_status", "server", "title", "technologies", "wildcard_match", "historical_ips"}, rows)
}

func FindingsCSV(w io.Writer, s *model.Snapshot) error {
	var rows [][]string
	for _, f := range s.Findings {
		rows = append(rows, []string{f.ID, f.Severity, f.Confidence, f.Category, f.Asset, f.Title, f.Detail, f.Recommendation, strings.Join(f.Evidence, " ")})
	}
	return writeCSV(w, []string{"id", "severity", "confidence", "category", "asset", "title", "detail", "recommendation", "evidence"}, rows)
}

func LookalikesCSV(w io.Writer, l *model.LookalikeScan) error {
	var rows [][]string
	for _, c := range l.Candidates {
		uni := ""
		if c.Unicode != "" {
			uni = defang.Domain(c.Unicode)
		}
		rows = append(rows, []string{defang.Domain(c.Domain), uni, c.Technique, fmt.Sprint(c.Registered), c.Level, fmt.Sprint(c.Score),
			defang.Domain(strings.Join(append(append([]string{}, c.A...), c.AAAA...), " ")), defang.Domain(strings.Join(c.MX, "; ")), defang.Domain(strings.Join(c.NS, "; ")),
			fmt.Sprint(c.CertCount), fdate(c.LatestCert), fmt.Sprint(c.FreshCert), fmt.Sprint(c.LikelyOwned), strings.Join(c.Notes, "; ")})
	}
	return writeCSV(w, []string{"domain", "unicode", "technique", "registered", "level", "score", "ips", "mx", "name_servers",
		"cert_count", "latest_cert", "fresh_cert", "likely_owned_by_target", "notes"}, rows)
}
