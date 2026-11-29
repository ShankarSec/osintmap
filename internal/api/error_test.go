package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestErrorEnvelope(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, http.StatusNotFound, CodeCaseNotFound, "Case does not exist")
	if w.Code != http.StatusNotFound {
		t.Fatalf("status %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
	var got ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Success || got.ErrorCode != CodeCaseNotFound || got.Message != "Case does not exist" {
		t.Fatalf("envelope %+v", got)
	}
	// The example in the specification must round-trip exactly.
	want := `{"success":false,"error_code":"CASE_NOT_FOUND","message":"Case does not exist"}`
	if strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("body %s", w.Body.String())
	}
}

func TestSuccessEnvelope(t *testing.T) {
	w := httptest.NewRecorder()
	WriteSuccess(w, http.StatusCreated, map[string]string{"id": "C-1"})
	var got SuccessResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !got.Success {
		t.Fatalf("%+v %v", got, err)
	}
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d", w.Code)
	}
}
