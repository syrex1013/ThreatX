package agent

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/probe"
)

func b64e(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestAuditSecurityHeaders(t *testing.T) {
	out := auditSecurityHeaders(http.Header{}, "https://t.example/")
	got := map[string]string{}
	for _, r := range out {
		got[r.Check] = r.Status
	}
	for _, c := range []string{"content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy"} {
		if got[c] != "missing" {
			t.Fatalf("%s: want missing, got %q", c, got[c])
		}
	}
	hh := http.Header{}
	hh.Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
	hh.Set("Strict-Transport-Security", "max-age=31536000")
	hh.Set("Referrer-Policy", "no-referrer-when-downgrade")
	hh.Add("Set-Cookie", "sid=abc; Path=/")
	out = auditSecurityHeaders(hh, "https://t.example/")
	got = map[string]string{}
	for _, r := range out {
		got[r.Check] = r.Status
	}
	if got["content-security-policy"] != "weak" {
		t.Fatalf("csp want weak, got %q", got["content-security-policy"])
	}
	if got["x-frame-options"] != "missing" {
		t.Fatalf("xfo want missing (no frame-ancestors), got %q", got["x-frame-options"])
	}
	if got["cookie:sid"] != "weak" {
		t.Fatalf("cookie want weak, got %q", got["cookie:sid"])
	}
}

func TestInspectJWT(t *testing.T) {
	hdr := b64e(`{"alg":"HS256","typ":"JWT"}`)
	now := time.Now().Unix()
	pl := b64e(fmt.Sprintf(`{"sub":"u1","role":"admin","iat":%d,"exp":%d}`, now, now+3600))
	sig, err := probe.HMACSign(hdr+"."+pl, "k1tt0", "HS256")
	if err != nil {
		t.Fatal(err)
	}
	out, err := inspectJWT(hdr+"."+pl+"."+sig, "k1tt0")
	if err != nil {
		t.Fatal(err)
	}
	var verified, roleNote bool
	for _, f := range out["findings"].([]string) {
		switch {
		case len(f) >= 10 && f[:10] == "signature ":
			verified = true
		case len(f) > 6 && f[:6] == "claim ":
			roleNote = true
		}
	}
	if !verified || !roleNote {
		t.Fatalf("want signature+role findings, got %v", out["findings"])
	}
	// Wrong secret does not verify.
	out, err = inspectJWT(hdr+"."+pl+"."+sig, "wrongsecret")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out["findings"].([]string) {
		if f == "signature verifies with the supplied secret: the secret is weak or reused; try it to forge other claims" {
			t.Fatalf("wrong secret must not verify: %v", out["findings"])
		}
	}
	// Humanized exp present.
	if _, ok := out["claims"].(map[string]any)["exp_h"]; !ok {
		t.Fatal("want exp_h humanized claim")
	}
	// Malformed token errors.
	if _, err := inspectJWT("not-a-token", ""); err == nil {
		t.Fatal("want error for malformed token")
	}
}

func TestCORSScanReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}))
	defer srv.Close()
	res := probe.CORSScan(t.Context(), srv.Client(), srv.URL+"/", []string{"https://evil.example"})
	hit := false
	for _, r := range res {
		if r.OriginReflected && r.Note != "" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("want a reflected+creds note, got %+v", res)
	}
}

func TestRedirectScanNote(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		if to := r.URL.Query().Get("to"); to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(302)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res := probe.RedirectScan(t.Context(), srv.Client(), srv.URL+"/go?to=x", "to", "", []string{"https://evil.example"})
	if len(res) != 1 {
		t.Fatalf("want 1 result, got %+v", res)
	}
	if res[0].Note == "" || res[0].Location != "https://evil.example" {
		t.Fatalf("want external-location note, got %+v", res[0])
	}
}

func TestToolTargetInScopeGate(t *testing.T) {
	ctx := context.Background()
	if err := toolTargetInScope(ctx, ""); err == nil {
		t.Fatal("empty target must fail")
	}
	if err := toolTargetInScope(ctx, "203.0.113.10"); err != nil {
		t.Fatalf("no scope attached: %v", err)
	}
	gated := intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: "7", Enabled: func() bool { return true }})
	if err := toolTargetInScope(gated, "example.com"); err == nil || !strings.Contains(err.Error(), "target gate is not attached") {
		t.Fatalf("enabled scope without interceptor must refuse, got: %v", err)
	}
	if err := toolTargetInScope(gated, ""); err == nil {
		t.Fatal("gated empty target must fail")
	}
}
