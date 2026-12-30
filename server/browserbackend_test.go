package server

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func stockBrowserRow() *db.MCPServer {
	return &db.MCPServer{
		Name:    "browser",
		Command: "playwright-mcp",
		Args:    json.RawMessage(`["--headless","--browser","chromium","--proxy-server","http://127.0.0.1:8899"]`),
		Env:     json.RawMessage(`{"NODE_EXTRA_CA_CERTS":"/certs/ca.pem"}`),
	}
}

func rowArgs(t *testing.T, row *db.MCPServer) []string {
	t.Helper()
	var args []string
	if err := json.Unmarshal(row.Args, &args); err != nil {
		t.Fatal(err)
	}
	return args
}

func TestCamoufoxMCPRowRewritesStockRow(t *testing.T) {
	t.Setenv("THREATX_BROWSER_BACKEND", "camoufox")
	t.Setenv("THREATX_CAMOUFOX_CACHE", t.TempDir())
	row := camoufoxMCPRow(stockBrowserRow(), t.TempDir())
	if row == nil {
		t.Fatal("expected camoufox row")
	}
	if row.Command != camoufoxMCPCommand {
		t.Fatalf("command = %q", row.Command)
	}
	args := rowArgs(t, row)
	for _, want := range []string{"--headless", "--config", "--ignore-https-errors"} {
		if !slices.Contains(args, want) {
			t.Fatalf("args missing %q: %v", want, args)
		}
	}
	// --proxy-server and its value survive (both servers understand it).
	if i := slices.Index(args, "--proxy-server"); i < 0 || i+1 >= len(args) || args[i+1] != "http://127.0.0.1:8899" {
		t.Fatalf("proxy args not preserved: %v", args)
	}
	// Playwright-only flags and their values are gone.
	for _, bad := range []string{"--browser", "chromium", "--channel", "--cdp-endpoint"} {
		if slices.Contains(args, bad) {
			t.Fatalf("args kept playwright-only flag %q: %v", bad, args)
		}
	}
	var env map[string]string
	if err := json.Unmarshal(row.Env, &env); err != nil {
		t.Fatal(err)
	}
	if env["SSL_CERT_FILE"] != "/certs/ca.pem" {
		t.Fatalf("SSL_CERT_FILE = %q", env["SSL_CERT_FILE"])
	}
	if env["XDG_CACHE_HOME"] == "" {
		t.Fatal("XDG_CACHE_HOME not injected")
	}
}

func TestCamoufoxMCPRowLeavesCustomRow(t *testing.T) {
	t.Setenv("THREATX_BROWSER_BACKEND", "camoufox")
	custom := stockBrowserRow()
	custom.Command = "my-browser-mcp"
	if row := camoufoxMCPRow(custom, t.TempDir()); row != nil {
		t.Fatal("custom command must not be rewritten")
	}
}

func TestCamoufoxMCPRowChromiumBackend(t *testing.T) {
	t.Setenv("THREATX_BROWSER_BACKEND", "chromium")
	if row := camoufoxMCPRow(stockBrowserRow(), t.TempDir()); row != nil {
		t.Fatal("chromium backend must keep playwright-mcp")
	}
}

func TestCamoufoxMCPConfigWritten(t *testing.T) {
	dir := t.TempDir()
	path := ensureCamoufoxMCPConfig(dir)
	if path == "" {
		t.Fatal("config path empty")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Browser struct {
			Provider        string         `json:"provider"`
			CamoufoxOptions map[string]any `json:"camoufoxOptions"`
		} `json:"browser"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Browser.Provider != "camoufox" {
		t.Fatalf("provider = %q", cfg.Browser.Provider)
	}
	if cfg.Browser.CamoufoxOptions["geoip"] != true || cfg.Browser.CamoufoxOptions["humanize"] != true {
		t.Fatalf("antidetect options missing: %v", cfg.Browser.CamoufoxOptions)
	}
}
