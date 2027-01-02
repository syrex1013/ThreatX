package llm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	cursorOAuthTokenURL = "https://api2.cursor.sh/oauth/token"
	cursorOAuthClientID = "KbZUR41cY7W6zRSdpSUJ7I7mLYBKOCmB"
	cursorRefreshSkew   = 5 * time.Minute
)

// CursorOAuthPersist is called after a successful token refresh so the host can
// store the updated credential JSON in encrypted storage.
type CursorOAuthPersist func(ctx context.Context, credentialJSON string) error

// CursorMCPExec answers in-flight MCP exec frames during a Cursor run.
type CursorMCPExec func(ctx context.Context, toolCallID, toolName string, argsJSON []byte) (resultText string, isError bool, err error)

type cursorOAuthCred struct {
	AccessToken  string
	RefreshToken string
	RawJSON      string
}

type cursorTokenSource struct {
	mu       sync.Mutex
	refresh  singleflight.Group
	cred     cursorOAuthCred
	client   *http.Client
	baseURL  string
	persist  CursorOAuthPersist
	plainRef *string // optional: canonical JSON backing cred; updated on refresh
}

func parseCursorOAuthCredential(apiKey string) (cursorOAuthCred, error) {
	raw := strings.TrimSpace(apiKey)
	if raw == "" {
		return cursorOAuthCred{}, errors.New("llm/cursor: missing Cursor OAuth credential")
	}
	if !strings.HasPrefix(raw, "{") {
		return cursorOAuthCred{AccessToken: raw, RawJSON: raw}, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return cursorOAuthCred{}, fmt.Errorf("llm/cursor: invalid OAuth JSON: %w", err)
	}
	access := cursorJSONString(m, "access_token", "access", "accessToken")
	refresh := cursorJSONString(m, "refresh_token", "refresh", "refreshToken")
	if access == "" {
		return cursorOAuthCred{}, errors.New("llm/cursor: missing access_token in OAuth JSON")
	}
	return cursorOAuthCred{AccessToken: access, RefreshToken: refresh, RawJSON: raw}, nil
}

func cursorJSONString(m map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			var s string
			if json.Unmarshal(v, &s) == nil && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// CursorOAuthKeyHint returns a redacted display hint for stored Cursor credentials.
func CursorOAuthKeyHint(apiKey string) string {
	c, err := parseCursorOAuthCredential(apiKey)
	if err != nil || c.AccessToken == "" {
		if len(apiKey) >= 4 {
			return "cursor-oauth…" + apiKey[len(apiKey)-4:]
		}
		return "cursor-oauth"
	}
	tok := c.AccessToken
	if len(tok) >= 4 {
		return "cursor-oauth…" + tok[len(tok)-4:]
	}
	return "cursor-oauth"
}

func (ts *cursorTokenSource) accessToken(ctx context.Context) (string, error) {
	ts.mu.Lock()
	access := ts.cred.AccessToken
	refresh := ts.cred.RefreshToken
	ts.mu.Unlock()
	if access == "" {
		return "", errors.New("llm/cursor: empty access token")
	}
	if refresh == "" || !cursorJWTExpiringSoon(access, cursorRefreshSkew) {
		return access, nil
	}
	v, err, _ := ts.refresh.Do("refresh", func() (any, error) {
		return ts.refreshLocked(ctx, refresh)
	})
	if err != nil {
		return "", err
	}
	return v.(string), nil
}

func (ts *cursorTokenSource) invalidateAndRetry(ctx context.Context) (string, error) {
	ts.mu.Lock()
	refresh := ts.cred.RefreshToken
	ts.mu.Unlock()
	if refresh == "" {
		return "", errors.New("llm/cursor: unauthorized and no refresh token")
	}
	ts.refresh = singleflight.Group{}
	_, err, _ := ts.refresh.Do("refresh", func() (any, error) {
		return ts.refreshLocked(ctx, refresh)
	})
	if err != nil {
		return "", err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.cred.AccessToken, nil
}

func (ts *cursorTokenSource) refreshLocked(ctx context.Context, refreshToken string) (string, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.cred.RefreshToken != "" {
		refreshToken = ts.cred.RefreshToken
	}
	if refreshToken == "" {
		return "", errors.New("llm/cursor: missing refresh token")
	}
	body, _ := json.Marshal(map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     cursorOAuthClientID,
		"refresh_token": refreshToken,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cursorOAuthTokenURL, strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", classifyConnectHTTPError(resp.StatusCode, raw)
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ShouldLogout bool   `json:"shouldLogout"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("llm/cursor: refresh decode: %w", err)
	}
	if out.ShouldLogout {
		return "", errors.New("llm/cursor: session ended; re-authenticate with Cursor")
	}
	if out.AccessToken == "" {
		return "", errors.New("llm/cursor: refresh returned no access token")
	}
	if out.RefreshToken == "" {
		out.RefreshToken = refreshToken
	}
	plain := mergeCursorOAuthJSON(ts.cred.RawJSON, out.AccessToken, out.RefreshToken)
	ts.cred.AccessToken = out.AccessToken
	ts.cred.RefreshToken = out.RefreshToken
	ts.cred.RawJSON = plain
	if ts.plainRef != nil {
		*ts.plainRef = plain
	}
	if ts.persist != nil {
		if err := ts.persist(ctx, plain); err != nil {
			return out.AccessToken, fmt.Errorf("llm/cursor: persist refreshed token: %w", err)
		}
	}
	return out.AccessToken, nil
}

func mergeCursorOAuthJSON(previous, access, refresh string) string {
	var m map[string]any
	if strings.HasPrefix(strings.TrimSpace(previous), "{") {
		_ = json.Unmarshal([]byte(previous), &m)
	}
	if m == nil {
		m = map[string]any{}
	}
	m["access_token"] = access
	m["refresh_token"] = refresh
	m["access"] = access
	m["refresh"] = refresh
	b, _ := json.Marshal(m)
	return string(b)
}

func cursorJWTExpiringSoon(token string, skew time.Duration) bool {
	exp, ok := cursorJWTExpiry(token)
	if !ok {
		// Opaque access tokens (non-JWT) are not refreshed proactively.
		return false
	}
	return time.Until(exp) < skew
}

func cursorJWTExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}, false
	}
	sec := int64(claims.Exp)
	return time.Unix(sec, 0), true
}

func redactCursorSecrets(s string) string {
	if i := strings.Index(strings.ToLower(s), "bearer "); i >= 0 {
		return s[:i+len("bearer ")] + "█"
	}
	return s
}