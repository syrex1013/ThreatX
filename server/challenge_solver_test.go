package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/agent"
)

const challengeTestClearance = "cf-test-clearance-123"

func newChallengeTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	challengeHTML := `<!doctype html><html><head><title>Just a moment...</title></head><body><h1>Just a moment...</h1><p>Checking your browser before accessing the site.</p><script>
setTimeout(function(){ document.cookie = "cf_clearance=` + challengeTestClearance + `; path=/; SameSite=Lax"; location.reload(); }, 250);
</script></body></html>`
	handler := func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("cf_clearance")
		cleared := err == nil && c.Value == challengeTestClearance
		if r.URL.Path == "/api/secret" {
			if !cleared {
				w.Header().Set("CF-Mitigated", "challenge")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(challengeHTML))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"token":"solved-token"}`))
			return
		}
		if !cleared {
			w.Header().Set("CF-Mitigated", "challenge")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(challengeHTML))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Protected App</title></head><body><h1>Welcome</h1><p>page content ready</p></body></html>`))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/secret", handler)
	mux.HandleFunc("/", handler)
	return httptest.NewServer(mux)
}

func TestChallengeSolveWithHeadlessBrowser(t *testing.T) {
	if _, err := findChromium(); err != nil {
		t.Skip("no Chromium available for headless challenge solver test")
	}
	srv := newChallengeTestServer(t)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	res, err := solveChallengeWithBrowser(ctx, ExecPrivilege{}, agent.ChallengeSolveRequest{
		URL:         srv.URL + "/",
		WaitSeconds: 20,
		Replays: []agent.ChallengeReplayRequest{
			{URL: srv.URL + "/api/secret"},
			{URL: "/api/secret"},
		},
	})
	if err != nil {
		t.Fatalf("solveChallengeWithBrowser: %v", err)
	}
	if !res.Solved {
		t.Fatalf("challenge not solved: %+v", res)
	}
	if !res.ChallengeDetected {
		t.Fatalf("challenge was not detected: %+v", res)
	}
	if res.CFClarance != challengeTestClearance {
		t.Fatalf("cf_clearance = %q, want %q (cookies=%+v)", res.CFClarance, challengeTestClearance, res.Cookies)
	}
	if !strings.Contains(res.CookieHeader, "cf_clearance="+challengeTestClearance) {
		t.Fatalf("cookie_header missing cf_clearance: %q", res.CookieHeader)
	}
	if res.UserAgent == "" || strings.Contains(strings.ToLower(res.UserAgent), "headless") {
		t.Fatalf("unexpected user agent: %q", res.UserAgent)
	}
	if len(res.Replays) != 2 {
		t.Fatalf("replays = %+v, want 2 results", res.Replays)
	}
	for i, rep := range res.Replays {
		if rep.Error != "" || rep.Status != http.StatusOK || !strings.Contains(rep.Body, "solved-token") {
			t.Fatalf("replay %d failed: %+v", i, rep)
		}
	}
}

// TestChallengeSolveLiveTarget is a manual verification helper: set
// THREATX_CHALLENGE_LIVE_URL to a real challenged URL and run just this test to
// see whether headless Chromium clears it from this machine's egress path.
func TestChallengeSolveLiveTarget(t *testing.T) {
	target := strings.TrimSpace(os.Getenv("THREATX_CHALLENGE_LIVE_URL"))
	if target == "" {
		t.Skip("THREATX_CHALLENGE_LIVE_URL not set")
	}
	if _, err := findChromium(); err != nil {
		t.Skip("no Chromium available")
	}
	waitSecs := 45
	if v := strings.TrimSpace(os.Getenv("THREATX_CHALLENGE_WAIT_SECONDS")); v != "" {
		if n, convErr := strconv.Atoi(v); convErr == nil && n > 0 {
			waitSecs = n
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(waitSecs+55)*time.Second)
	defer cancel()
	res, err := solveChallengeWithBrowser(ctx, ExecPrivilege{}, agent.ChallengeSolveRequest{URL: target, WaitSeconds: waitSecs})
	if err != nil {
		t.Fatalf("solve live challenge: %v", err)
	}
	title := res.Title
	if len(title) > 120 {
		title = title[:120]
	}
	t.Logf("live challenge result: solved=%v detected=%v kind=%q status=%d title=%q cf_clearance_set=%v elapsed=%dms note=%q",
		res.Solved, res.ChallengeDetected, res.ChallengeKind, res.Status, title, res.CFClarance != "", res.ElapsedMS, res.Note)
}
