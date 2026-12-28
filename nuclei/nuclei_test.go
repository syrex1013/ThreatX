package nuclei

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseAndRunTemplate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vuln":
			w.Header().Set("X-Check", "abc123")
			_, _ = io.WriteString(w, `{"version":"1.2.3","token":"secret-42"}`)
		case "/safe":
			_, _ = io.WriteString(w, `{"version":"2.0.0"}`)
		}
	}))
	defer srv.Close()
	raw := `id: test-cve
info:
  name: Test probe
  severity: high
  tags: [cve, cve-2024-0001]
http:
  - method: GET
    path:
      - "{{BaseURL}}/vuln"
      - "{{BaseURL}}/safe"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        regex: ["\"version\":\"1\\.2\\.3\""]
    extractors:
      - type: regex
        name: token
        regex: ["secret-([0-9]+)"]
        group: 1
      - type: json
        name: version
        json: ["version"]
`
	tpl, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), srv.Client(), tpl, srv.URL, nil)
	if len(res) != 2 {
		t.Fatalf("results = %d, want 2", len(res))
	}
	if !res[0].Matched || res[1].Matched {
		t.Fatalf("unexpected results: %+v", res)
	}
	if got := res[0].Extracted["token"]; len(got) != 1 || got[0] != "42" {
		t.Fatalf("regex extractor = %+v", res[0].Extracted)
	}
	if got := res[0].Extracted["version"]; len(got) != 1 || got[0] != "1.2.3" {
		t.Fatalf("json extractor = %+v", res[0].Extracted)
	}
	if m := MatchCVE([]*Template{tpl}, "CVE-2024-0001"); len(m) != 1 {
		t.Fatalf("MatchCVE = %d", len(m))
	}
}

func TestGenerateFromCapturedAndRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/secret" && r.Header.Get("X-IMO") == "yes" {
			_, _ = io.WriteString(w, "welcome token=ok")
			return
		}
		_, _ = io.WriteString(w, "nope")
	}))
	defer srv.Close()
	tpl, raw, err := GenerateFromCaptured("GET", srv.URL+"/secret?x=1", map[string]string{"X-IMO": "yes"}, "", 200, "token=ok", "Captured secret")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "X-IMO") || tpl.ID == "" {
		t.Fatalf("bad generated template:\n%s", raw)
	}
	res := Run(context.Background(), srv.Client(), tpl, srv.URL, nil)
	if len(res) != 1 || !res[0].Matched {
		t.Fatalf("generated template did not match: %+v", res)
	}
}

func TestDefaultTemplatesMatchTraversalFixture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.EscapedPath(), "%2e") || strings.Contains(r.URL.Path, "/etc/passwd") {
			_, _ = io.WriteString(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	ts := DefaultTemplates()
	if len(ts) < 2 {
		t.Fatalf("default templates = %d", len(ts))
	}
	matched := 0
	for _, tpl := range ts {
		for _, r := range Run(context.Background(), srv.Client(), tpl, srv.URL, nil) {
			if r.Matched {
				matched++
			}
		}
	}
	if matched == 0 {
		t.Fatal("expected built-in traversal template to match fixture")
	}
	if len(MatchCVE(ts, "CVE-2021-41773")) != 1 {
		t.Fatal("expected CVE template match")
	}
}

func TestNegativeMatcher(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello world")
	}))
	defer srv.Close()
	tpl, err := Parse([]byte(`id: neg
info:
  name: Negative matcher
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        words: ["absent"]
        negative: true
`))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), srv.Client(), tpl, srv.URL, nil)
	if len(res) != 1 || !res[0].Matched {
		t.Fatalf("negative matcher failed: %+v", res)
	}
}
