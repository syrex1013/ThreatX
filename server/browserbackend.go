package server

import (
	"fmt"
	"log/slog"

	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/syrex1013/ThreatX/db"
)

// Camoufox anti-detect browser backend.
//
// The seeded "browser" MCP row still points at playwright-mcp + Chromium. When
// the camoufox-playwright-mcp server is installed, THREATX re-points the stock
// row at it at dial time (the DB row itself is untouched, so an operator who
// customized the row keeps their command). The Python server launches
// Camoufox — a Firefox build with C++-level fingerprint spoofing — with
// geoip locale/timezone matching, humanized input and COOP disabled (the last
// one lets Cloudflare Turnstile checkboxes be clicked at all).
//
// THREATX_BROWSER_BACKEND selects the backend:
//
//	auto (default) — camoufox when the server binary is on PATH, else chromium
//	camoufox       — camoufox, failing loudly when the binary is missing
//	chromium       — stock playwright-mcp + Chromium (also the fallback for
//	                deployments without the Python MCP server)
//
// The opt-in shared browser (live view / takeover) stays Chromium: it is
// driven over CDP, which Camoufox does not speak. The CDP-based challenge
// solver likewise stays Chromium.
const camoufoxMCPCommand = "camoufox-playwright-mcp"

var camoufoxMCPInstalled = sync.OnceValue(func() bool {
	_, err := exec.LookPath(camoufoxMCPCommand)
	return err == nil
})

func browserBackendCamoufox() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("THREATX_BROWSER_BACKEND"))) {
	case "camoufox":
		return true
	case "chromium", "chrome", "playwright":
		return false
	default: // auto / unset
		return camoufoxMCPInstalled()
	}
}

// isStockPlaywrightMCPRow reports whether the row is the unmodified seeded
// playwright-mcp invocation (direct binary or stock `npx @playwright/mcp`).
// Anything else is an operator customization and is never rewritten.
func isStockPlaywrightMCPRow(command string, args []string) bool {
	if command == "playwright-mcp" {
		return true
	}
	if command != "npx" {
		return false
	}
	for _, a := range args {
		if a == "@playwright/mcp" || strings.HasPrefix(a, "@playwright/mcp@") {
			return true
		}
	}
	return false
}

// camoufoxDropFlags are playwright-mcp-only flags that either do not exist in
// the Python server or would override the camoufox provider (a --browser or
// --cdp-endpoint would switch it back to a stock engine). Flags that take a
// separate value consume it. Everything else — including --proxy-server, which
// both servers understand — is preserved.
var camoufoxDropFlags = map[string]bool{
	"--browser": true, "--channel": true, "--cdp-endpoint": true,
	"--executable-path": true, "--user-data-dir": true,
}

// camoufoxMCPConfigPath is where the generated server config lives. It sits in
// the data dir (root-owned 0644) so the executor uid can read it.
func camoufoxMCPConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "camoufox-mcp.json")
}

// camoufoxMCPOptions returns the camoufoxOptions object for the generated
// config: every anti-detect feature the launcher offers that does not need a
// paid Camoucat tier or break page functionality. THREATX_CAMOUFOX_OPTIONS (a
// JSON object) overrides individual keys for operators who need tuning.
func camoufoxMCPOptions() map[string]any {
	opts := map[string]any{
		"geoip":        true, // timezone/locale/geolocation follow the exit IP
		"humanize":     true, // human-like cursor/keyboard cadence
		"disable_coop": true, // lets Turnstile-style cross-origin checkboxes be clicked
	}
	if raw := strings.TrimSpace(os.Getenv("THREATX_CAMOUFOX_OPTIONS")); raw != "" {
		var over map[string]any
		if err := json.Unmarshal([]byte(raw), &over); err == nil {
			for k, v := range over {
				opts[k] = v
			}
		} else {
			slog.Info(fmt.Sprintf("[browser] THREATX_CAMOUFOX_OPTIONS is not a JSON object, ignoring: %v", err))
		}
	}
	return opts
}

var camoufoxConfigOnce = sync.Map{} // dataDir -> written path

// ensureCamoufoxMCPConfig writes the server config once per data dir and
// returns its path. A write failure is logged and the server still launches
// with its built-in camoufox defaults.
func ensureCamoufoxMCPConfig(dataDir string) string {
	path := camoufoxMCPConfigPath(dataDir)
	if _, ok := camoufoxConfigOnce.Load(path); ok {
		return path
	}
	cfg := map[string]any{
		"browser": map[string]any{
			"provider":        "camoufox",
			"camoufoxOptions": camoufoxMCPOptions(),
		},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err == nil {
		if err := os.MkdirAll(dataDir, 0o755); err == nil {
			err = os.WriteFile(path, append(raw, '\n'), 0o644)
		}
	}
	if err != nil {
		slog.Info(fmt.Sprintf("[browser] could not write camoufox MCP config %s: %v (running with server defaults)", path, err))
		return ""
	}
	camoufoxConfigOnce.Store(path, struct{}{})
	return path
}

// camoufoxMCPRow returns a dial-time copy of the stock browser MCP row that
// launches camoufox-playwright-mcp instead of playwright-mcp, or nil when the
// backend is not camoufox or the row is operator-customized.
func camoufoxMCPRow(m *db.MCPServer, dataDir string) *db.MCPServer {
	if m == nil || (m.Transport != "" && m.Transport != "stdio") {
		return nil
	}
	args := decodeStrSlice(m.Args)
	if !isStockPlaywrightMCPRow(m.Command, args) {
		return nil
	}
	if !browserBackendCamoufox() {
		return nil
	}

	out := make([]string, 0, len(args)+4)
	hasHeadless, hasProxy := false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, _, hasEq := strings.Cut(a, "=")
		if camoufoxDropFlags[name] {
			if !hasEq {
				i++ // separate value form: skip it too
			}
			continue
		}
		if a == "--headless" || strings.HasPrefix(a, "--headless=") {
			hasHeadless = true
		}
		if a == "--proxy-server" || strings.HasPrefix(a, "--proxy-server=") {
			hasProxy = true
		}
		out = append(out, a)
	}
	if !hasHeadless {
		out = append(out, "--headless")
	}
	if cfg := ensureCamoufoxMCPConfig(dataDir); cfg != "" {
		out = append(out, "--config", cfg)
	}
	// The recording proxy MITMs TLS; Chromium trusted it via the CA env the
	// proxy sync installs. The Python server has no equivalent env for the
	// browser, so ignore cert errors only when a proxy is actually attached.
	if hasProxy {
		out = append(out, "--ignore-https-errors")
	}

	cp := *m
	cp.Command = camoufoxMCPCommand
	cp.Args = encodeJSON(out)

	env := decodeStrMap(m.Env)
	if ca := env["NODE_EXTRA_CA_CERTS"]; ca != "" {
		if env["SSL_CERT_FILE"] == "" {
			env["SSL_CERT_FILE"] = ca
		}
	}
	// Camoufox resolves its browser cache through XDG_CACHE_HOME (platformdirs).
	// The image bakes the download under THREATX_CAMOUFOX_CACHE, a shared dir the
	// executor uid can read; without it the per-user cache would be empty.
	cache := strings.TrimSpace(os.Getenv("THREATX_CAMOUFOX_CACHE"))
	if cache == "" {
		cache = strings.TrimSpace(os.Getenv("XDG_CACHE_HOME"))
	}
	if cache != "" && env["XDG_CACHE_HOME"] == "" {
		env["XDG_CACHE_HOME"] = cache
	}
	cp.Env = encodeJSON(env)
	return &cp
}
