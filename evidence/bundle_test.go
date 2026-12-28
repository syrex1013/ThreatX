package evidence

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildAndVerifyEvidenceBundle(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	req := "POST /api/orders HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"x\":\"1\"}"
	resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"secret\":42}"
	res, err := Build(BundleInput{
		FindingID: 7, Name: "IDOR in orders", Severity: "high", Status: "confirmed",
		Summary: "Order 42 is readable by another user.", Evidence: "GET /api/orders/42",
		AssetURL: "https://example.test/api/orders/42",
		Captures: []Capture{{
			Role: "proof", Note: "unauthorized read", Method: "POST", URL: "https://example.test/api/orders",
			Status: 200, ReqHead: strings.Split(req, "\r\n\r\n")[0], ReqBody: []byte("{\"x\":\"1\"}"),
			RespHead: strings.Split(resp, "\r\n\r\n")[0], RespBody: []byte("{\"secret\":42}"),
			CapturedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		}},
		Screenshots: []Screenshot{{Name: "proof.png", Data: []byte{0x89, 'P', 'N', 'G'}}},
		Retest:      map[string]any{"fixed": false},
		CreatedAt:   time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), Key: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Zip == nil || res.Manifest.Signature == "" {
		t.Fatal("missing zip/signature")
	}
	m, err := VerifyZip(res.Zip)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if m.FindingID != 7 || len(m.Files) < 5 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	zr, _ := zip.NewReader(bytes.NewReader(res.Zip), int64(len(res.Zip)))
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"finding.md", "finding.json", "manifest.json", "har/evidence.har", "replay.sh", "screenshots/proof.png", "retest-diff.json", "public-key.pem", "captures/01/request.http", "captures/01/response.http"} {
		if !names[want] {
			t.Errorf("bundle missing %s (have %v)", want, names)
		}
	}
	// tamper one file and expect verification failure
	var tampered bytes.Buffer
	zw := zip.NewWriter(&tampered)
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if f.Name == "finding.md" {
			b = append(b, []byte("tampered")...)
		}
		w, _ := zw.Create(f.Name)
		_, _ = w.Write(b)
	}
	zw.Close()
	if _, err := VerifyZip(tampered.Bytes()); err == nil {
		t.Fatal("expected tampered bundle to fail verification")
	}
	_ = pub
	capture := res.Manifest
	_ = capture
	if curl := CurlFromCapture(Capture{Method: "POST", URL: "https://example.test/api/orders"}); !strings.Contains(curl, "curl") {
		t.Fatalf("bad curl: %s", curl)
	}
}

func TestDiffResponsesAndRawHTTP(t *testing.T) {
	before := ResponseSnapshot{Status: 200, Headers: map[string][]string{"Content-Type": {"application/json"}, "X-Old": {"1"}}, Body: "{\"error\":\"SQL syntax\"}"}
	after := ResponseSnapshot{Status: 200, Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: "{\"ok\":true}"}
	d := DiffResponses(before, after)
	if !d.BodyChanged || d.BodySimilarity >= 1 || d.LinesAdded == 0 || d.LinesRemoved == 0 {
		t.Fatalf("unexpected diff: %+v", d)
	}
	if len(d.Headers) != 1 || d.Headers[0].Name != "x-old" {
		t.Fatalf("header diff = %+v", d.Headers)
	}
	same := DiffResponses(before, before)
	if same.BodyChanged || same.BodySimilarity != 1 || len(same.Headers) != 0 {
		t.Fatalf("identical diff = %+v", same)
	}
	rawB := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nbad")
	rawA := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	rd, err := DiffRawHTTP(rawB, rawA)
	if err != nil || !rd.StatusChanged || rd.BeforeStatus != 500 || rd.AfterStatus != 200 {
		t.Fatalf("raw diff = %+v err=%v", rd, err)
	}
	// JSON wrapper roundtrip
	bb, _ := json.Marshal(before)
	ab, _ := json.Marshal(after)
	if _, err := DiffJSON(bb, ab); err != nil {
		t.Fatal(err)
	}
	_ = http.MethodGet
	_ = httptest.NewServer
}
