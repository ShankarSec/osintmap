package collect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestConfirmNXDOMAIN(t *testing.T) {
	for body, want := range map[string]string{
		`{"Status":3,"AD":false}`:  "nxdomain",
		`{"Status":0,"Answer":[]}`: "exists",
		`{"Status":2}`:             "unknown",
		`<html>`:                   "unknown",
		`{"Status":3,"Answer":[{"type":5,"data":"x.trafficmanager.net."}]}`: "exists",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept") != "application/dns-json" {
				t.Error("missing dns-json Accept")
			}
			w.Write([]byte(body))
		}))
		h := newCrtHTTP(t, nil)
		h.Retries = 1
		if got, _ := ConfirmNXDOMAIN(context.Background(), h, srv.URL, "p.trafficmanager.net."); got != want {
			t.Errorf("%s: got %s want %s", body, got, want)
		}
		srv.Close()
	}
}
