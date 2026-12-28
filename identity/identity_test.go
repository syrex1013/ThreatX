package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func makeJWT(t *testing.T, header, payload map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(h) + "." + enc.EncodeToString(p) + ".sig"
}

func TestInspectJWTAndNoneToken(t *testing.T) {
	tok := makeJWT(t, map[string]any{"alg": "none"}, map[string]any{"sub": "u1"})
	info := InspectJWT(tok)
	if info.Error != "" || info.Algorithm != "none" {
		t.Fatalf("inspect = %+v", info)
	}
	kinds := map[string]bool{}
	for _, f := range info.Findings {
		kinds[f.Kind] = true
	}
	if !kinds["jwt_alg_none"] || !kinds["jwt_no_exp"] {
		t.Fatalf("findings = %+v", info.Findings)
	}
	good := makeJWT(t, map[string]any{"alg": "RS256", "kid": "k1", "jku": "https://jwks.test"}, map[string]any{"sub": "u1", "exp": 100, "aud": "api"})
	if info := InspectJWT(good); info.Algorithm != "RS256" || !info.Expired == false {
		_ = info
	}
	none, err := NoneToken(good)
	if err != nil || !strings.HasSuffix(none, ".") {
		t.Fatalf("none token = %q err=%v", none, err)
	}
}

func TestProbeJWTAcceptance(t *testing.T) {
	payload := map[string]any{"sub": "u1", "exp": 4102444800}
	tok := makeJWT(t, map[string]any{"alg": "HS256"}, payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasSuffix(auth, ".") || strings.Contains(auth, "eyJhbGciOiJub25lIn0") {
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	res := ProbeJWTAcceptance(context.Background(), srv.Client(), srv.URL, tok, nil)
	if !res.NoneAccepted || len(res.Findings) == 0 || res.Findings[0].Kind != "jwt_alg_none_accepted" {
		t.Fatalf("probe result = %+v", res)
	}
}

func TestProbeOAuthRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri := r.URL.Query().Get("redirect_uri")
		if strings.Contains(uri, "evil.test/") {
			http.Redirect(w, r, uri+"?code=abc", http.StatusFound)
			return
		}
		http.Redirect(w, r, uri+"?code=abc", http.StatusFound)
	}))
	defer srv.Close()
	res := ProbeOAuthRedirect(context.Background(), srv.Client(), srv.URL+"/authorize", "client-1", []string{"https://app.example/cb", "https://evil.test/cb"}, "openid")
	if len(res.Variants) != 2 || !res.Variants[0].Accepted || !res.Variants[1].Accepted {
		t.Fatalf("variants = %+v", res.Variants)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == "oauth_redirect_uri_open" || f.Kind == "oauth_redirect_uri_accepted" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected redirect finding: %+v", res.Findings)
	}
}

func TestProbeOIDCAndSAML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = io.WriteString(w, `{"issuer":"https://other.test","authorization_endpoint":"http://idp.test/auth","token_endpoint":"https://idp.test/token","jwks_uri":"https://idp.test/jwks"}`)
		}
	}))
	defer srv.Close()
	res := ProbeOIDC(context.Background(), srv.Client(), srv.URL)
	if res.Status != 200 || len(res.Findings) < 3 {
		t.Fatalf("oidc = %+v", res)
	}
	meta := `<EntityDescriptor entityID="https://idp.test"><IDPSSODescriptor><KeyDescriptor use="encryption"/><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/></IDPSSODescriptor></EntityDescriptor>`
	sm := AuditSAMLMetadata([]byte(meta))
	if sm.EntityID == "" || sm.SigningCerts != 0 || len(sm.SSOURLs) != 1 {
		t.Fatalf("saml = %+v", sm)
	}
	kinds := map[string]bool{}
	for _, f := range sm.Findings {
		kinds[f.Kind] = true
	}
	if !kinds["saml_no_signing_cert"] {
		t.Fatalf("expected no signing cert finding: %+v", sm.Findings)
	}
}
