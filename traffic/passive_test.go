package traffic

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

func TestAnalyzeExchangeDetectors(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer abc.def.ghi")
	hdr.Set("Cookie", "session=1")
	hdr.Set("Origin", "https://evil.example")
	reqBody := []byte(`{"role":"admin","plan":"enterprise","org_id":"550e8400-e29b-41d4-a716-446655440000","callback":"https://attacker.example/cb"}`)
	rh := http.Header{}
	rh.Set("Access-Control-Allow-Origin", "https://evil.example")
	rh.Set("Access-Control-Allow-Credentials", "true")
	rh.Set("X-Echo", "reflected-value")
	ex := PassiveExchange{
		Method: "POST", URL: "https://api.target.example/api/orders/12345?next=https://evil.example&q=reflected-value",
		Host: "api.target.example", RequestHeaders: hdr, RequestBody: reqBody,
		ResponseStatus: 200, ResponseHeaders: rh, ResponseBody: []byte(`<html>reflected-value</html>`),
	}
	triggers := AnalyzeExchange(ex)
	classes := map[string]bool{}
	for _, tr := range triggers {
		classes[tr.Class] = true
		if tr.Fingerprint == "" || tr.Host != "api.target.example" {
			t.Fatalf("trigger missing metadata: %+v", tr)
		}
	}
	for _, want := range []string{"idor", "open_redirect", "ssrf", "mass_assignment", "cors", "reflection"} {
		if !classes[want] {
			t.Fatalf("missing trigger class %q in %+v", want, triggers)
		}
	}
}

func TestAnalyzeExchangeJWTQuirks(t *testing.T) {
	hdrJSON := `{"alg":"RS256","kid":"../../dev/null","jku":"https://evil.example/jwks.json"}`
	tok := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + ".sig"
	h := http.Header{}
	h.Set("Authorization", "Bearer "+tok)
	triggers := AnalyzeExchange(PassiveExchange{Method: "GET", URL: "https://app.example/api/me", Host: "app.example", RequestHeaders: h, ResponseStatus: 200})
	found := false
	for _, tr := range triggers {
		if tr.Class == "jwt" && strings.Contains(tr.Evidence, "JWT header") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing jwt trigger: %+v", triggers)
	}
}

func TestAnalyzeExchangeIgnoresUnauthenticatedIDs(t *testing.T) {
	triggers := AnalyzeExchange(PassiveExchange{Method: "GET", URL: "https://app.example/public/12345", Host: "app.example", ResponseStatus: 200})
	for _, tr := range triggers {
		if tr.Class == "idor" {
			t.Fatalf("unauthenticated numeric path should not trigger IDOR: %+v", tr)
		}
	}
}
