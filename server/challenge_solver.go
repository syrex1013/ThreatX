package server

import (
	"log/slog"

	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/syrex1013/ThreatX/agent"
)

const (
	challengeDefaultWait  = 45 * time.Second
	challengeMaxWait      = 180 * time.Second
	challengePollInterval = 500 * time.Millisecond
	challengeMaxReplays   = 10
)

// solveChallenge is the Server callback wired into the agent challenge_solve tool.
func (s *Server) solveChallenge(ctx context.Context, req agent.ChallengeSolveRequest) (*agent.ChallengeSolveResult, error) {
	return solveChallengeWithBrowser(ctx, s.execPriv, req)
}

// challengeBrowserArgs builds the dedicated headless browser command line for
// the challenge solver. Unlike the shared operator browser, this is an ephemeral
// per-call browser used only to clear a JS/bot challenge. It uses Camoucat
// (anti-detect Firefox) when available, or Chromium as a fallback, applying
// common automation-hiding flags and routing every connection through the task's
// scope-gated loopback egress proxy when one is provided.
func challengeBrowserArgs(profileDir, proxy, ua, goos string) []string {
	args := []string{
		"--user-data-dir=" + profileDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--password-store=basic",
		"--disable-dev-shm-usage",
		"--window-size=1366,768",
		"--disable-blink-features=AutomationControlled",
		"--lang=en-US",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-default-apps",
		"--disable-sync",
		"--no-pings",
		"--metrics-recording-only",
		"--mute-audio",
		"--disable-background-timer-throttling",
		"--disable-renderer-backgrounding",
		"--disable-backgrounding-occluded-windows",
	}
	if os.Getenv("THREATX_CHALLENGE_HEADFUL") != "1" {
		args = append([]string{"--headless=new"}, args...)
	}
	if goos == "windows" {
		args = append(args, "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0")
	} else {
		args = append(args, "--remote-debugging-pipe")
	}
	if goos == "linux" {
		args = append(args, "--no-sandbox", "--disable-gpu", "--disable-software-rasterizer")
	}
	if proxy != "" {
		args = append(args, "--proxy-server="+proxy, "--proxy-bypass-list=<-loopback>")
	}
	if ua != "" {
		args = append(args, "--user-agent="+ua)
	}
	return append(args, "about:blank")
}

type challengeCDPCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Secure   bool    `json:"secure"`
	HTTPOnly bool    `json:"httpOnly"`
	SameSite string  `json:"sameSite"`
	Expires  float64 `json:"expires"`
	Session  bool    `json:"session"`
}

type challengeDocResponse struct {
	Status  int
	Headers map[string]string
	URL     string
}

type challengeSnap struct {
	Ready  string `json:"ready"`
	Title  string `json:"title"`
	URL    string `json:"url"`
	Text   string `json:"text"`
	Status int    `json:"status"`
}

const challengeSnapshotJS = `(() => {
  let status = 0;
  try {
    const n = performance.getEntriesByType('navigation')[0];
    if (n && typeof n.responseStatus === 'number') status = n.responseStatus;
  } catch (e) {}
  return JSON.stringify({
    ready: document.readyState || '',
    title: document.title || '',
    url: location.href || '',
    text: ((document.body && document.body.innerText) || '').slice(0, 2000),
    status: status
  });
})()`

// challengeStealthJS is intentionally minimal: Chromium launched from the CLI
// already reports navigator.webdriver=false and Chrome Client Hints; extra
// property overrides tend to create detectable inconsistencies.
const challengeStealthJS = `(() => {
  try { Object.defineProperty(navigator, 'webdriver', { get: () => false }); } catch (e) {}
})()`

// solveChallengeWithBrowser navigates a dedicated headless Chromium to the URL,
// waits for a JavaScript/bot challenge to clear, reads all cookies (including
// HttpOnly cf_clearance) via CDP, and optionally replays requests inside the
// cleared page context.
func solveChallengeWithBrowser(ctx context.Context, priv ExecPrivilege, req agent.ChallengeSolveRequest) (*agent.ChallengeSolveResult, error) {
	start := time.Now()
	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url must be http(s): %q", rawURL)
	}
	wait := time.Duration(req.WaitSeconds) * time.Second
	if wait <= 0 {
		wait = challengeDefaultWait
	}
	if wait > challengeMaxWait {
		wait = challengeMaxWait
	}
	total := req.Timeout
	if total <= 0 {
		total = wait + 2*time.Minute
	}
	if total < wait+30*time.Second {
		total = wait + 30*time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()

	exe, err := findChromium()
	if err != nil {
		return nil, fmt.Errorf("challenge browser unavailable: %w (install Chromium/Playwright or set THREATX_BROWSER_EXECUTABLE)", err)
	}
	root, err := os.MkdirTemp("", "threatx-challenge-")
	if err != nil {
		return nil, fmt.Errorf("challenge browser temp dir: %w", err)
	}
	defer os.RemoveAll(root)
	profileDir, err := prepareSharedBrowserProfileDir(root, "profile", priv)
	if err != nil {
		return nil, fmt.Errorf("challenge browser profile: %w", err)
	}

	ua := strings.TrimSpace(req.UserAgent)
	if ua == "" {
		ua = challengeNativeUA(ctx, exe, runtime.GOOS)
	}
	cmd := exec.Command(exe, challengeBrowserArgs(profileDir, req.ProxyURL, ua, runtime.GOOS)...)
	cmd.Env = append(agentProcessEnv(priv), "DBUS_SESSION_BUS_ADDRESS=/dev/null", "XDG_RUNTIME_DIR=/tmp", "NO_AT_BRIDGE=1")
	applyExecCredential(cmd, priv)
	if stderr, err := cmd.StderrPipe(); err == nil {
		go drainBrowserLog(stderr)
	}
	conn, _, err := startCDPProcess(ctx, cmd, profileDir, nil)
	if err != nil {
		return nil, fmt.Errorf("start challenge browser: %w", err)
	}
	defer func() {
		conn.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	// Create a page target and attach with flattened sessions.
	raw, err := conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"})
	if err != nil {
		return nil, fmt.Errorf("challenge browser new tab: %w", err)
	}
	var target struct {
		TargetID string `json:"targetId"`
	}
	if err := json.Unmarshal(raw, &target); err != nil || target.TargetID == "" {
		return nil, errors.New("challenge browser could not open a tab")
	}
	raw, err = conn.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true})
	if err != nil {
		return nil, fmt.Errorf("challenge browser attach: %w", err)
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(raw, &attached); err != nil || attached.SessionID == "" {
		return nil, errors.New("challenge browser could not attach to the tab")
	}
	sid := attached.SessionID

	for _, method := range []string{"Page.enable", "Runtime.enable", "Network.enable"} {
		if _, err := conn.Call(ctx, sid, method, nil); err != nil {
			return nil, fmt.Errorf("challenge browser %s: %w", method, err)
		}
	}

	// UA is applied at launch via --user-agent so Chromium's native
	// navigator.userAgentData / Sec-CH-UA client hints stay coherent with the
	// User-Agent header. Do not also override the UA via CDP: a synthetic
	// userAgentMetadata list is a visible mismatch to bot checks.
	_, _ = conn.Call(ctx, sid, "Emulation.setFocusEmulationEnabled", map[string]any{"enabled": true})
	_, _ = conn.Call(ctx, sid, "Page.bringToFront", nil)
	_, _ = conn.Call(ctx, sid, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": 1366, "height": 768, "deviceScaleFactor": 1, "mobile": false,
		"screenWidth": 1366, "screenHeight": 768,
	})
	_, _ = conn.Call(ctx, sid, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": challengeStealthJS})

	// Track the latest main-document response (status + headers like cf-mitigated).
	evCh, unsubscribe := conn.SubscribeRawEvents()
	defer unsubscribe()
	doneEv := make(chan struct{})
	defer close(doneEv)
	var docMu sync.Mutex
	var lastDoc challengeDocResponse
	go func() {
		for {
			select {
			case <-doneEv:
				return
			case frame, ok := <-evCh:
				if !ok {
					return
				}
				var env struct {
					Method    string          `json:"method"`
					SessionID string          `json:"sessionId"`
					Params    json.RawMessage `json:"params"`
				}
				if json.Unmarshal(frame, &env) != nil {
					continue
				}
				if os.Getenv("THREATX_CHALLENGE_DEBUG") != "" {
					switch env.Method {
					case "Runtime.exceptionThrown", "Log.entryAdded", "Network.loadingFailed", "Runtime.consoleAPICalled":
						slog.Info(fmt.Sprintf("[challenge] event %s: %.500s", env.Method, string(env.Params)))
					case "Network.responseReceived":
						var pr struct {
							Type     string `json:"type"`
							Response struct {
								URL    string `json:"url"`
								Status int    `json:"status"`
							} `json:"response"`
						}
						if json.Unmarshal(env.Params, &pr) == nil {
							slog.Info(fmt.Sprintf("[challenge] resp %d %s (%s)", pr.Response.Status, pr.Response.URL, pr.Type))
						}
					case "Network.requestWillBeSent":
						var rr struct {
							Type    string `json:"type"`
							Request struct {
								URL     string            `json:"url"`
								Headers map[string]string `json:"headers"`
							} `json:"request"`
						}
						if json.Unmarshal(env.Params, &rr) == nil && rr.Type == "Document" {
							slog.Info(fmt.Sprintf("[challenge] req %s headers=%v", rr.Request.URL, rr.Request.Headers))
						}
					}
				}
				if env.Method != "Network.responseReceived" || env.SessionID != sid {
					continue
				}
				var p struct {
					Type     string `json:"type"`
					Response struct {
						URL     string                     `json:"url"`
						Status  int                        `json:"status"`
						Headers map[string]json.RawMessage `json:"headers"`
					} `json:"response"`
				}
				if json.Unmarshal(env.Params, &p) != nil || (p.Type != "" && p.Type != "Document") {
					continue
				}
				headers := map[string]string{}
				for k, v := range p.Response.Headers {
					if val := cdpHeaderValue(v); val != "" {
						headers[strings.ToLower(k)] = val
					}
				}
				docMu.Lock()
				lastDoc = challengeDocResponse{Status: p.Response.Status, Headers: headers, URL: p.Response.URL}
				docMu.Unlock()
			}
		}
	}()
	readDoc := func() challengeDocResponse {
		docMu.Lock()
		defer docMu.Unlock()
		cp := lastDoc
		cp.Headers = map[string]string{}
		for k, v := range lastDoc.Headers {
			cp.Headers[k] = v
		}
		return cp
	}

	if _, err := conn.Call(ctx, sid, "Page.navigate", map[string]any{"url": rawURL}); err != nil {
		return nil, fmt.Errorf("challenge browser navigate: %w", err)
	}

	targetHost := u.Hostname()
	deadline := time.Now().Add(wait)
	var (
		snap              challengeSnap
		cookies           []challengeCDPCookie
		solved            bool
		challengeDetected bool
		challengeKind     string
		stable            int
	)
	nextClick := time.Time{}
	var clearanceSeenAt time.Time
	reloadedAfterClearance := false
	for {
		if ctx.Err() != nil {
			break
		}
		snap = evalChallengeSnapshot(ctx, conn, sid)
		doc := readDoc()
		cookies = getChallengeCookies(ctx, conn, sid)
		relevantNow := challengeRelevantCookies(cookies, targetHost)
		cfNow := challengeFindCookie(relevantNow, "cf_clearance")
		if cfNow != "" && clearanceSeenAt.IsZero() {
			clearanceSeenAt = time.Now()
		}
		kind := classifyChallengePage(doc.Status, doc.Headers["cf-mitigated"], snap.Title, snap.Text, snap.URL)
		if kind != "" {
			challengeDetected = true
			challengeKind = kind
			stable = 0
			if cfNow != "" && !reloadedAfterClearance && time.Since(clearanceSeenAt) > 3*time.Second {
				// The challenge issued cf_clearance but the interstitial is still
				// shown (verification loop): reload the original URL with the cookie.
				if _, err := conn.Call(ctx, sid, "Page.navigate", map[string]any{"url": rawURL}); err == nil {
					slog.Info(fmt.Sprintf("[challenge] reloading %s with fresh cf_clearance", rawURL))
				}
				reloadedAfterClearance = true
				nextClick = time.Time{}
				continue
			}
			if cfNow == "" && time.Now().After(nextClick) {
				if clicked := clickChallengeWidget(ctx, conn, sid); clicked {
					slog.Info(fmt.Sprintf("[challenge] clicked page verification widget"))
				}
				nextClick = time.Now().Add(4 * time.Second)
			}
		} else {
			pageReady := snap.Ready == "complete" && snap.URL != "" && !strings.HasPrefix(snap.URL, "about:")
			statusOK := doc.Status == 0 || doc.Status < 400
			if pageReady && statusOK {
				stable++
				if !challengeDetected || stable >= 2 {
					solved = true
					break
				}
			} else {
				stable = 0
			}
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(challengePollInterval):
		}
	}

	// Read cookies once more after the final poll (post-solve Set-Cookie may land late).
	if final := getChallengeCookies(ctx, conn, sid); len(final) > 0 {
		cookies = final
	}
	relevant := challengeRelevantCookies(cookies, targetHost)
	cookieHeader := challengeCookieHeader(relevant)
	cfClearance := challengeFindCookie(relevant, "cf_clearance")

	res := &agent.ChallengeSolveResult{
		Solved:            solved,
		ChallengeDetected: challengeDetected,
		ChallengeKind:     challengeKind,
		Status:            readDoc().Status,
		URL:               rawURL,
		FinalURL:          snap.URL,
		Title:             snap.Title,
		UserAgent:         ua,
		Cookies:           relevant,
		CookieHeader:      cookieHeader,
		CFClarance:        cfClearance,
		ElapsedMS:         time.Since(start).Milliseconds(),
	}
	if !solved {
		if os.Getenv("THREATX_CHALLENGE_DEBUG") != "" {
			slog.Info(fmt.Sprintf("[challenge] debug page: %s", evalChallengeDebug(ctx, conn, sid)))
			for _, c := range res.Cookies {
				v := c.Value
				if len(v) > 12 {
					v = v[:6] + "..." + v[len(v)-4:]
				}
				slog.Info(fmt.Sprintf("[challenge] cookie %s=%s domain=%s path=%s secure=%v httpOnly=%v expires=%.0f", c.Name, v, c.Domain, c.Path, c.Secure, c.HTTPOnly, c.Expires))
			}
			slog.Info(fmt.Sprintf("[challenge] last doc: %+v", readDoc()))
			if shot, err := conn.Call(ctx, sid, "Page.captureScreenshot", map[string]any{"format": "png"}); err == nil {
				var r struct {
					Data string `json:"data"`
				}
				if json.Unmarshal(shot, &r) == nil && r.Data != "" {
					if raw, derr := base64.StdEncoding.DecodeString(r.Data); derr == nil {
						_ = os.WriteFile("/tmp/threatx-challenge-debug.png", raw, 0o600)
						slog.Info(fmt.Sprintf("[challenge] debug screenshot: /tmp/threatx-challenge-debug.png"))
					}
				}
			}
		}
		if challengeDetected {
			res.Note = fmt.Sprintf("challenge (%s) did not clear within %s", challengeKind, wait)
		} else {
			res.Note = fmt.Sprintf("page did not finish loading within %s", wait)
		}
		return res, nil
	}

	if len(req.Replays) > challengeMaxReplays {
		req.Replays = req.Replays[:challengeMaxReplays]
	}
	if len(req.Replays) > 0 {
		replays, rerr := runChallengeReplays(ctx, conn, sid, req.Replays)
		if rerr != nil {
			res.Note = "challenge cleared, but replay failed: " + rerr.Error()
		} else {
			res.Replays = replays
			res.Note = "challenge cleared; replay requests executed inside the cleared page context"
		}
	}
	return res, nil
}

// challengeNativeUA returns a desktop Chrome User-Agent matching the browser
// binary's major version and the host OS. Passing it via --user-agent keeps
// Chromium's own Client Hints metadata coherent with the header.
func challengeNativeUA(ctx context.Context, exe, goos string) string {
	major := "131"
	vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(vctx, exe, "--version").Output(); err == nil {
		re := regexp.MustCompile(`(\d+)\.\d+\.\d+\.\d+`)
		if m := re.FindSubmatch(out); len(m) == 2 {
			major = string(m[1])
		}
	}
	switch goos {
	case "windows":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
	case "darwin":
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
	default:
		return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
	}
}

func cdpHeaderValue(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var arr []string
	if json.Unmarshal(raw, &arr) == nil {
		return strings.Join(arr, ", ")
	}
	return ""
}

func evalChallengeSnapshot(ctx context.Context, conn *cdpConn, sid string) challengeSnap {
	var out challengeSnap
	raw, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{
		"expression": challengeSnapshotJS, "returnByValue": true,
	})
	if err != nil {
		return out
	}
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Result.Value == "" {
		return out
	}
	var s struct {
		Ready  string `json:"ready"`
		Title  string `json:"title"`
		URL    string `json:"url"`
		Text   string `json:"text"`
		Status int    `json:"status"`
	}
	if json.Unmarshal([]byte(r.Result.Value), &s) != nil {
		return out
	}
	return challengeSnap{Ready: s.Ready, Title: s.Title, URL: s.URL, Text: s.Text, Status: s.Status}
}

func getChallengeCookies(ctx context.Context, conn *cdpConn, sid string) []challengeCDPCookie {
	raw, err := conn.Call(ctx, "", "Storage.getCookies", nil)
	if err != nil {
		raw, err = conn.Call(ctx, sid, "Network.getAllCookies", nil)
	}
	if err != nil {
		return nil
	}
	var out struct {
		Cookies []challengeCDPCookie `json:"cookies"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out.Cookies
}

func challengeCookieMatches(domain, host string) bool {
	d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "."))
	h := strings.ToLower(strings.TrimSpace(host))
	if d == "" || h == "" {
		return false
	}
	return h == d || strings.HasSuffix(h, "."+d)
}

func challengeRelevantCookies(all []challengeCDPCookie, host string) []agent.ChallengeCookie {
	out := make([]agent.ChallengeCookie, 0, len(all))
	for _, c := range all {
		if !challengeCookieMatches(c.Domain, host) {
			continue
		}
		out = append(out, agent.ChallengeCookie{
			Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path,
			Secure: c.Secure, HTTPOnly: c.HTTPOnly, SameSite: c.SameSite, Expires: c.Expires,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func challengeCookieHeader(cookies []agent.ChallengeCookie) string {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c.Name == "" {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func challengeFindCookie(cookies []agent.ChallengeCookie, name string) string {
	for _, c := range cookies {
		if strings.EqualFold(c.Name, name) {
			return c.Value
		}
	}
	return ""
}

// classifyChallengePage names a JS/bot challenge shown by the page, or "" when
// the page looks like a normal application response.
// challengeWidgetRectJS locates the visible Turnstile/Cloudflare verification
// widget container (its iframe may live in a closed shadow root, so the hidden
// cf-turnstile-response input's ancestor box is the reliable anchor).
const challengeWidgetRectJS = `(() => {
  const input = document.querySelector('[name="cf-turnstile-response"]');
  if (!input) return '';
  if (input.value) return '';
  const low = ((document.body && document.body.innerText) || '').toLowerCase();
  if (low.includes('verifying you are human') || low.includes('verification successful') || low.includes('waiting for')) return '';
  let el = input.parentElement;
  while (el && el !== document.body) {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    if (r.width >= 100 && r.height >= 30 && r.height <= 220 && s.display !== 'none' && s.visibility !== 'hidden' && r.left >= 0 && r.top >= 0 && r.left < innerWidth && r.top < innerHeight) {
      return JSON.stringify({x: r.left, y: r.top, w: r.width, h: r.height});
    }
    el = el.parentElement;
  }
  return '';
})()`

// clickChallengeWidget simulates a human-like click on the left side of a
// rendered Turnstile checkbox when a managed challenge presents one.
func clickChallengeWidget(ctx context.Context, conn *cdpConn, sid string) bool {
	raw, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": challengeWidgetRectJS, "returnByValue": true})
	if err != nil {
		return false
	}
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Result.Value == "" {
		return false
	}
	var box struct {
		X float64 `json:"x"`
		Y float64 `json:"y"`
		W float64 `json:"w"`
		H float64 `json:"h"`
	}
	if json.Unmarshal([]byte(r.Result.Value), &box) != nil || box.W <= 0 || box.H <= 0 {
		return false
	}
	x := box.X + 26
	y := box.Y + box.H/2
	// Small move sequence before pressing: some checks expect pointer movement.
	startX, startY := x-90, y-30
	for i := 1; i <= 4; i++ {
		t := float64(i) / 4
		mx := startX + (x-startX)*t
		my := startY + (y-startY)*t
		_, _ = conn.Call(ctx, sid, "Input.dispatchMouseEvent", map[string]any{
			"type": "mouseMoved", "x": mx, "y": my, "button": "none",
		})
		time.Sleep(15 * time.Millisecond)
	}
	_, _ = conn.Call(ctx, sid, "Input.dispatchMouseEvent", map[string]any{
		"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1,
	})
	time.Sleep(40 * time.Millisecond)
	_, _ = conn.Call(ctx, sid, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1,
	})
	return true
}

func evalChallengeDebug(ctx context.Context, conn *cdpConn, sid string) string {
	const js = `(() => {
  let uad = null;
  try { uad = navigator.userAgentData ? {brands: navigator.userAgentData.brands, mobile: navigator.userAgentData.mobile, platform: navigator.userAgentData.platform} : null; } catch (e) {}
  let webgl = null;
  try {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (gl) {
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      webgl = {vendor: gl.getParameter(gl.VENDOR), renderer: gl.getParameter(gl.RENDERER), unmaskedVendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : null, unmaskedRenderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : null};
    }
  } catch (e) { webgl = String(e); }
  let cfopt = null;
  try { cfopt = window._cf_chl_opt ? Object.keys(window._cf_chl_opt) : null; } catch (e) {}
  let frames = [];
  let shadowInfo = [];
  try {
    document.querySelectorAll('iframe').forEach(f => frames.push(f.src));
    document.querySelectorAll('*').forEach(el => {
      if (el.shadowRoot) {
        shadowInfo.push('shadow:' + el.tagName);
        el.shadowRoot.querySelectorAll('iframe').forEach(f => frames.push('shadow-iframe:' + f.src));
      }
    });
  } catch (e) {}
  return JSON.stringify({
    ua: navigator.userAgent,
    uad: uad,
    vis: document.visibilityState,
    focus: document.hasFocus(),
    turnstile: typeof window.turnstile,
    widget: !!document.querySelector('[name="cf-turnstile-response"]'),
    widgetVal: (document.querySelector('[name="cf-turnstile-response"]') || {}).value || '',
    webdriver: navigator.webdriver,
    langs: navigator.languages,
    plugins: navigator.plugins ? navigator.plugins.length : -1,
    chrome: !!window.chrome,
    webgl: webgl,
    notification: (typeof Notification !== 'undefined') ? Notification.permission : null,
    screen: [screen.width, screen.height, outerWidth, outerHeight, innerWidth, innerHeight, devicePixelRatio],
    cores: navigator.hardwareConcurrency,
    cfopt: cfopt,
    resources: performance.getEntriesByType('resource').map(e => e.name).slice(-15),
    scripts: Array.from(document.scripts).map(s => s.src).filter(Boolean).slice(0, 10),
    frames: frames,
    shadow: shadowInfo,
    html: (document.body && document.body.innerHTML || '').slice(0, 3500),
    url: location.href,
    title: document.title,
    text: (document.body && document.body.innerText || '').slice(0, 1200)
  });
})()`
	raw, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true})
	if err != nil {
		return "debug eval error: " + err.Error()
	}
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return string(raw)
	}
	return r.Result.Value
}

func classifyChallengePage(status int, cfMitigated, title, text, pageURL string) string {
	if strings.TrimSpace(cfMitigated) != "" {
		return "Cloudflare mitigation (" + strings.TrimSpace(cfMitigated) + ")"
	}
	combined := strings.ToLower(title + "\n" + text)
	for _, marker := range []string{
		"just a moment", "cf-chl", "cf_chl", "challenge-platform", "checking your browser",
		"verify you are human", "verify that you are human", "enable javascript and cookies",
		"cf-turnstile", "challenge-form", "ddos-guard", "attention required",
		"please complete the security check", "please solve the challenge",
	} {
		if strings.Contains(combined, marker) {
			return "JavaScript/bot challenge (" + marker + ")"
		}
	}
	lowURL := strings.ToLower(pageURL)
	if strings.Contains(lowURL, "__cf_chl") || strings.Contains(lowURL, "cf_chl_") {
		return "Cloudflare challenge redirect"
	}
	_ = status
	return ""
}

func runChallengeReplays(ctx context.Context, conn *cdpConn, sid string, replays []agent.ChallengeReplayRequest) ([]agent.ChallengeReplayResult, error) {
	type replaySpec struct {
		URL     string            `json:"url"`
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers,omitempty"`
		Body    string            `json:"body,omitempty"`
		MaxBody int               `json:"max_body"`
	}
	specs := make([]replaySpec, 0, len(replays))
	for _, r := range replays {
		raw := strings.TrimSpace(r.URL)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "://") {
			pu, err := url.Parse(raw)
			if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
				return nil, fmt.Errorf("replay url must be http(s): %q", r.URL)
			}
		} else if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "data:") {
			return nil, fmt.Errorf("replay url must be same-origin relative or http(s): %q", r.URL)
		}
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		if method == "" {
			method = http.MethodGet
		}
		maxBody := r.MaxBody
		if maxBody <= 0 {
			maxBody = 64 << 10
		}
		if maxBody > 256<<10 {
			maxBody = 256 << 10
		}
		if maxBody < 1024 {
			maxBody = 1024
		}
		specs = append(specs, replaySpec{URL: raw, Method: method, Headers: r.Headers, Body: r.Body, MaxBody: maxBody})
	}
	if len(specs) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(specs)
	if err != nil {
		return nil, err
	}
	expr := `(async () => {
  const reqs = ` + string(encoded) + `;
  const out = [];
  for (const r of reqs) {
    try {
      const u = new URL(r.url, location.href).toString();
      const init = { method: r.method || 'GET', credentials: 'include', redirect: 'follow', headers: r.headers || {} };
      if (r.body && init.method !== 'GET' && init.method !== 'HEAD') init.body = r.body;
      const resp = await fetch(u, init);
      const text = await resp.text();
      const hdrs = {};
      resp.headers.forEach((v, k) => { hdrs[k] = v; });
      out.push({ url: u, final_url: resp.url || u, status: resp.status, headers: hdrs, body: text.slice(0, r.max_body || 65536), truncated: text.length > (r.max_body || 65536) });
    } catch (e) {
      out.push({ url: r.url, error: String(e && e.message ? e.message : e) });
    }
  }
  return JSON.stringify(out);
})()`
	raw, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{
		"expression": expr, "awaitPromise": true, "returnByValue": true,
	})
	if err != nil {
		return nil, err
	}
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
		ExceptionDetails json.RawMessage `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if r.Result.Value == "" {
		if len(r.ExceptionDetails) > 0 && string(r.ExceptionDetails) != "null" {
			return nil, fmt.Errorf("browser fetch failed: %s", string(r.ExceptionDetails))
		}
		return nil, errors.New("browser fetch returned no result")
	}
	var out []agent.ChallengeReplayResult
	if err := json.Unmarshal([]byte(r.Result.Value), &out); err != nil {
		return nil, fmt.Errorf("decode browser fetch results: %w", err)
	}
	return out, nil
}
