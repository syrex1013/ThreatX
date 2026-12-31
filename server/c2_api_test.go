package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

)

func TestC2StatusUnconfigured(t *testing.T) {
	t.Setenv("THREATX_SLIVER_CONFIG", filepath.Join(t.TempDir(), "missing.cfg"))
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/c2/status", nil)
	s.c2Status(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	var out struct {
		Configured bool   `json:"configured"`
		Connected  bool   `json:"connected"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Configured || out.Connected {
		t.Fatalf("expected unconfigured, got %+v", out)
	}
	if out.Error == "" {
		t.Error("expected an error message for the missing config")
	}
}

func TestC2StatusBadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.cfg")
	if err := writeTestFile(path, `{"lhost":"","lport":0}`); err != nil {
		t.Fatal(err)
	}
	t.Setenv("THREATX_SLIVER_CONFIG", path)
	s := &Server{}
	rec := httptest.NewRecorder()
	s.c2Status(rec, httptest.NewRequest(http.MethodGet, "/api/c2/status", nil))
	var out struct {
		Configured bool   `json:"configured"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Configured || out.Error == "" {
		t.Fatalf("expected unconfigured + error, got %+v", out)
	}
}


func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
