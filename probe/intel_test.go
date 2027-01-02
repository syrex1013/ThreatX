package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseHTMLSurfaceAndTechStack(t *testing.T) {
	body := `<!doctype html><html><head><title> App Login </title><script src="/static/app.js"></script></head>
<body><a href="/login">Login</a><a href="/docs">Docs</a>
<form action="/signin" method="post"><input name="email"><input type="password" name="password"></form></body></html>`
	surf := ParseHTMLSurface("https://app.example.com/", body)
	if surf.Title != "App Login" {
		t.Fatalf("title = %q", surf.Title)
	}
	if len(surf.Forms) != 1 || !surf.Forms[0].HasPwd || surf.Forms[0].Method != "POST" || !strings.HasSuffix(surf.Forms[0].Action, "/signin") {
		t.Fatalf("forms = %+v", surf.Forms)
	}
	if len(surf.Scripts) != 1 || !strings.HasSuffix(surf.Scripts[0], "/static/app.js") {
		t.Fatalf("scripts = %+v", surf.Scripts)
	}
	foundAuth := false
	for _, a := range surf.Auth {
		if strings.HasSuffix(a, "/login") || strings.HasSuffix(a, "/signin") {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatalf("auth paths = %+v", surf.Auth)
	}
	h := http.Header{}
	h.Set("Server", "cloudflare")
	h.Set("X-Powered-By", "Express")
	tech := TechStackFingerprint(h, body)
	joined := strings.Join(tech, ",")
	if !strings.Contains(joined, "cloudflare") || !strings.Contains(joined, "express") {
		t.Fatalf("tech stack = %v", tech)
	}
}

func TestMineJSAndSourceMap(t *testing.T) {
	js := `//# sourceMappingURL=app.js.map
const FEATURE_NEW_CHECKOUT = true;
const q = gql` + "`" + `query GetUser($id: ID!) { user(id:$id) { id } }` + "`" + `;
fetch("/api/v2/internal/users");
fetch("https://api.example.com/admin/export");
`
	intel := MineJS("https://app.example.com/", js)
	if intel.SourceMapURL != "app.js.map" {
		t.Fatalf("sourcemap = %q", intel.SourceMapURL)
	}
	if len(intel.FeatureFlags) == 0 || intel.FeatureFlags[0] != "FEATURE_NEW_CHECKOUT" {
		t.Fatalf("flags = %+v", intel.FeatureFlags)
	}
	if len(intel.GraphQLOps) == 0 || !strings.Contains(intel.GraphQLOps[0], "GetUser") {
		t.Fatalf("graphql ops = %+v", intel.GraphQLOps)
	}
	hasInternal := false
	for _, r := range intel.Routes {
		if strings.Contains(r.URL, "/api/v2/internal/users") {
			hasInternal = true
		}
	}
	if !hasInternal {
		t.Fatalf("routes = %+v", intel.Routes)
	}
	rawMap := []byte(`{"sources":["src/a.js"],"sourcesContent":["const FEATURE_BETA = true; fetch(\"/api/hidden/export\"); query ListSecrets { secrets }"]}`)
	mi := ParseSourceMap("https://app.example.com/", rawMap)
	if len(mi.Routes) == 0 || len(mi.FeatureFlags) == 0 || len(mi.GraphQLOps) == 0 {
		t.Fatalf("sourcemap intel incomplete: %+v", mi)
	}
}

func TestBootstrapDeterministic(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "nginx")
		_, _ = w.Write([]byte(`<html><head><title>Shop</title><script src="/app.js"></script></head><body><form action="/login" method="post"><input type="password" name="pw"></form><a href="/checkout">Checkout</a></body></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`const FEATURE_CHECKOUT_V2 = true; fetch("/api/v2/orders"); //# sourceMappingURL=app.js.map`))
	})
	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"sources":["a.js"],"sourcesContent":["mutation UpgradeRole { upgrade } fetch(\"/api/admin/role\")"]}`))
	})
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"paths":{"/api/v1/users":{"get":{}}}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res := Bootstrap(context.Background(), srv.Client(), srv.URL+"/", BootstrapOptions{})
	if res.Error != "" {
		t.Fatalf("bootstrap error: %s", res.Error)
	}
	if res.Status != 200 || res.Title != "Shop" {
		t.Fatalf("status/title = %d/%q", res.Status, res.Title)
	}
	if len(res.TechStack) == 0 || len(res.Surface.Forms) == 0 || len(res.Routes) == 0 {
		t.Fatalf("incomplete bootstrap: tech=%v forms=%v routes=%v", res.TechStack, res.Surface.Forms, res.Routes)
	}
	joined := ""
	for _, r := range res.Routes {
		joined += r.URL + " "
	}
	if !strings.Contains(joined, "/api/v2/orders") || !strings.Contains(joined, "/api/v1/users") || !strings.Contains(joined, "/api/admin/role") {
		t.Fatalf("routes missing mined endpoints: %s", joined)
	}
	if len(res.FeatureFlags) == 0 || len(res.GraphQLOps) == 0 || len(res.SourceMaps) == 0 {
		t.Fatalf("missing client intel: flags=%v gql=%v maps=%v", res.FeatureFlags, res.GraphQLOps, res.SourceMaps)
	}
}
