package proof

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/identity"
)

func httptestReplay(client *http.Client) VerifierReplay {
	return func(ctx context.Context, req VerifyRequest) (VerifyResponse, error) {
		var body io.Reader
		if req.Body != "" {
			body = strings.NewReader(req.Body)
		}
		m := req.Method
		if m == "" {
			m = http.MethodGet
		}
		hreq, err := http.NewRequestWithContext(ctx, m, req.URL, body)
		if err != nil {
			return VerifyResponse{}, err
		}
		for k, v := range req.Headers {
			hreq.Header.Set(k, v)
		}
		start := time.Now()
		resp, err := client.Do(hreq)
		if err != nil {
			return VerifyResponse{}, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		hdr := map[string]string{}
		for k := range resp.Header {
			hdr[k] = resp.Header.Get(k)
		}
		return VerifyResponse{Status: resp.StatusCode, Headers: hdr, Body: string(b), DurationMS: time.Since(start).Milliseconds()}, nil
	}
}

func TestVerifySQLiErrorAndBooleanAndStability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") && !strings.Contains(id, "AND '1'") {
			fmt.Fprint(w, "You have an error in your SQL syntax near '''")
			return
		}
		if strings.Contains(id, "'1'='2") {
			fmt.Fprint(w, "no results")
			return
		}
		fmt.Fprint(w, "row one row two row three")
	}))
	defer srv.Close()
	res := VerifySQLi(context.Background(), httptestReplay(srv.Client()), VerifyRequest{Method: "GET", URL: srv.URL + "/item?id=1"})
	if res.Verdict != "verified" || !res.Vulnerable {
		t.Fatalf("expected verified sqli, got %+v", res)
	}
	// Boolean differential only (no SQL error signature).
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "'1'='2") {
			fmt.Fprint(w, "nothing found here")
			return
		}
		fmt.Fprint(w, "account name alice balance 100 points")
	}))
	defer srv2.Close()
	res = VerifySQLi(context.Background(), httptestReplay(srv2.Client()), VerifyRequest{Method: "GET", URL: srv2.URL + "/item?id=1"})
	if res.Verdict != "verified" {
		t.Fatalf("expected boolean verified, got %+v", res)
	}
	// Unstable baseline must be inconclusive.
	var n int
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		fmt.Fprintf(w, "response %d", n)
	}))
	defer srv3.Close()
	res = VerifySQLi(context.Background(), httptestReplay(srv3.Client()), VerifyRequest{Method: "GET", URL: srv3.URL + "/item?id=1"})
	if res.Verdict == "verified" || res.Vulnerable {
		t.Fatalf("unstable baseline must not verify: %+v", res)
	}
}

func TestVerifyGraphQLAndJWT(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "__schema") {
			fmt.Fprint(w, `{"data":{"__schema":{"types":[{"name":"User"}]}}}`)
			return
		}
		if strings.Contains(string(body), "a: __typename") {
			fmt.Fprint(w, `{"data":{"a":"Query","b":"Query"}}`)
			return
		}
		if strings.Contains(string(body), "threatx_nonexistent_field") {
			fmt.Fprint(w, `{"errors":[{"message":"Cannot query field. Did you mean '__typename'?"}]}`)
			return
		}
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
	defer srv.Close()
	res := VerifyGraphQL(context.Background(), httptestReplay(srv.Client()), VerifyRequest{URL: srv.URL + "/graphql"}, nil)
	if res.Verdict != "verified" || !res.Vulnerable {
		t.Fatalf("expected graphql verified, got %+v", res)
	}

	// JWT alg=none accepted.
	orig := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwiZXhwIjo0MTAyNDQ0ODAwfQ.sig"
	// Construct a cleaner valid token with identity helpers.
	var hdrB, payB []byte
	hdrB, _ = json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	payB, _ = json.Marshal(map[string]any{"sub": "1", "exp": time.Now().Add(time.Hour).Unix()})
	orig = identityB64(hdrB) + "." + identityB64(payB) + ".sig"
	jwtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasSuffix(auth, ".") {
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(401)
	}))
	defer jwtSrv.Close()
	res2 := VerifyJWTOIDC(context.Background(), httptestReplay(jwtSrv.Client()), VerifyRequest{Method: "GET", URL: jwtSrv.URL + "/me"}, JWTOIDCOptions{Token: orig, TestExpired: true})
	if res2.Verdict != "verified" || !res2.Vulnerable {
		t.Fatalf("expected jwt verified, got %+v (orig=%s)", res2, orig)
	}
	_ = identity.InspectJWT
}

func identityB64(b []byte) string {
	return base64RawURLEncode(b)
}
