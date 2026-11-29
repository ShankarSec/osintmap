package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPIV2MountedWithEnvelope(t *testing.T) {
	s := fixture(t, 2)
	srv := s.Handler()
	for _, path := range []string{
		"/api/v2/", "/api/v2/health", "/api/v2/cases", "/api/v2/emails",
		"/api/v2/authentication", "/api/v2/iocs", "/api/v2/correlation",
		"/api/v2/campaigns", "/api/v2/evidence", "/api/v2/story",
		"/api/v2/reports", "/api/v2/mitre", "/api/v2/openapi.json", "/api/v2/docs",
	} {
		rec := get(srv, path, "127.0.0.1:8787")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-OSINTMAP-API-Version") == "" {
			t.Fatalf("%s missing version header", path)
		}
	}
	rec := get(srv, "/api/v2/cases?page=1&per_page=1&min_risk=0", "127.0.0.1:8787")
	var env struct {
		Success bool `json:"success"`
		Meta    struct {
			Version string `json:"version"`
			Page    int    `json:"page"`
			PerPage int    `json:"per_page"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.Success || env.Meta.Version != "2.0.0" || env.Meta.PerPage != 1 {
		t.Fatalf("bad v2 envelope: %+v %v", env, err)
	}
	if strings.Contains(rec.Body.String(), "example.com") {
		t.Fatal("v2 case record leaked an undefanged domain")
	}
}

func TestAPIV2IPAnalysisProjection(t *testing.T) {
	s := fixture(t, 1)
	dir := filepath.Join(s.Store.Dir, "scans", "ip", "ipscan-1")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := `{"id":"ipscan-1","target":"8.8.8.8","status":"completed","created_at":"2026-11-26T10:00:00Z",
	"observation":{"ip":"8.8.8.8","classification":{"version":"ipv4","category":"public","globally_ok":true},
	"network":{"name":"GOOGLE","country":"US","rir":"ARIN","prefix":"8.8.8.0/24","source":"rdap"},
	"asn":{"number":"AS15169","name":"Google LLC","country":"US"},"source":"rdap+ripestat",
	"warnings":["provider disagreement"],"collected_at":"2026-11-26T10:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(dir, "scan.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := get(s.Handler(), "/api/v2/ips?q=GOOGLE", "127.0.0.1:8787")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var env struct {
		Data []struct {
			IP       string `json:"ip"`
			Risk     int    `json:"risk"`
			ASN      string `json:"asn"`
			Geo      string `json:"geolocation"`
			Threat   string `json:"threat"`
			ReportID string `json:"report_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Data) != 1 {
		t.Fatalf("expected one IP record, got %d", len(env.Data))
	}
	row := env.Data[0]
	if row.IP != "8[.]8[.]8[.]8" || row.ASN == "" || row.Geo == "" || row.Threat == "" || row.ReportID == "" {
		t.Fatalf("bad IP projection: %+v", row)
	}
	if row.Risk <= 0 {
		t.Fatal("risk score missing")
	}
	if strings.Contains(rec.Body.String(), `"ip":"8.8.8.8"`) {
		t.Fatal("raw IP leaked")
	}
}

func TestAPIV2ReadOnly(t *testing.T) {
	s := fixture(t, 1)
	rec := mutation(s, http.MethodPost, "/api/v2/cases", "{}", true)
	if rec.Code == http.StatusOK {
		t.Fatal("v2 accepted a mutation")
	}
}
