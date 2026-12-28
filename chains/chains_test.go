package chains

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSynthesizeSQLiChainAndVerifyProbe(t *testing.T) {
	var seenQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQuery = r.URL.RawQuery
		if strings.Contains(r.URL.RawQuery, "%27") || strings.Contains(r.URL.RawQuery, "'") {
			_, _ = io.WriteString(w, "You have an error in your SQL syntax near '''")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	in := []Finding{{
		ID: "f-1", Name: "SQL injection in search", VulnClass: "SQL Injection", Severity: "high",
		Status: "confirmed", Evidence: "GET " + srv.URL + "/search?q=test caused SQL syntax error",
		AssetURL: srv.URL + "/search?q=test",
	}}
	cs := Synthesize(in)
	if len(cs) != 1 {
		t.Fatalf("chains = %d, want 1", len(cs))
	}
	c := cs[0]
	if c.FindingIDs[0] != "f-1" || len(c.Steps) != 3 {
		t.Fatalf("unexpected chain: %+v", c)
	}
	if !c.Steps[0].Verified {
		t.Fatal("seed finding step should be verified from confirmed evidence")
	}
	hasProbe := false
	for _, st := range c.Steps {
		if st.Probe != nil {
			hasProbe = true
		}
	}
	if !hasProbe {
		t.Fatal("expected generated next-step probe")
	}
	verified, err := Verify(context.Background(), srv.Client(), c)
	if err != nil {
		t.Fatal(err)
	}
	if seenQuery == "" {
		t.Fatal("probe was not executed")
	}
	if verified.Steps[1].Status != "verified" {
		t.Fatalf("expected sqli probe verified, got %+v", verified.Steps[1])
	}
}

func TestSynthesizeSSRFChainAndIDORMutation(t *testing.T) {
	cs := Synthesize([]Finding{{
		ID: "f-2", Name: "SSRF via url parameter", Severity: "critical", Status: "confirmed",
		Evidence: "GET http://example.test/api/fetch?url=abc returned internal metadata",
	}})
	if len(cs) != 1 || cs[0].ID == "" {
		t.Fatalf("expected ssrf chain, got %+v", cs)
	}
	idor := Synthesize([]Finding{{ID: "f-3", Name: "IDOR in invoice", Severity: "medium", Evidence: "GET https://example.test/api/invoices/41"}})
	if len(idor) != 1 || idor[0].Steps[1].Probe == nil || !strings.Contains(idor[0].Steps[1].Probe.URL, "/42") {
		t.Fatalf("expected mutated idor URL, got %+v", idor)
	}
}

func TestSynthesizeEmpty(t *testing.T) {
	if got := Synthesize(nil); len(got) != 0 {
		t.Fatalf("expected no chains, got %+v", got)
	}
}
