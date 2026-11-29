package leaks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"osintmap/internal/evidence"
)

// A provider answering 200 with an error object, an unrelated document or an
// absurd count must be reported as a FAILED provider, never as "no leaks".
func TestProviderRejectsBadSchemas(t *testing.T) {
	for name, body := range map[string]string{
		"error-object": `{"error":"quota exceeded"}`,
		"unrelated":    `{"hello":"world"}`,
		"array":        `[]`,
		"negative":     `{"total":-5,"employees":-5}`,
		"non-numeric":  `{"employees":"lots"}`,
		"huge":         `{"employees":1e30}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			ev := evidence.NewLog()
			for _, p := range []Provider{HudsonRock{HTTP: newHTTP(ev), Base: srv.URL}, ProxyNova{HTTP: newHTTP(ev), Base: srv.URL}} {
				res, err := p.Query(context.Background(), target())
				if err == nil {
					t.Fatalf("%s accepted %s as success (matches=%d)", p.Name(), body, len(res.Matches))
				}
			}
		})
	}
	// valid shapes still pass, including zero and string counts
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"total":0,"employees":"2","users":null,"third_parties":0}`)
	}))
	defer srv.Close()
	res, err := HudsonRock{HTTP: newHTTP(evidence.NewLog()), Base: srv.URL}.Query(context.Background(), target())
	if err != nil || len(res.Matches) != 1 || res.Matches[0].Count != 2 {
		t.Fatalf("valid response mishandled: %v %+v", err, res)
	}
}
