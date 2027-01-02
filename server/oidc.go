package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

type oidcConfig struct {
	Name         string
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	DefaultRole  string
	AdminGroup   string
	Scopes       string
}

func oidcSetting(pg *db.DB, env, key, def string) string {
	if v := strings.TrimSpace(env); v != "" {
		return v
	}
	if pg != nil {
		if raw, ok, err := pg.GetSetting(key); err == nil && ok && strings.TrimSpace(raw) != "" {
			return strings.TrimSpace(raw)
		}
	}
	return def
}

// oidcConfig resolves OIDC settings from env vars first, then settings rows.
func (s *Server) oidcConfig() (oidcConfig, bool) {
	var pg *db.DB
	if s != nil && s.m != nil {
		pg = s.m.pg
	}
	cfg := oidcConfig{
		Name:         oidcSetting(pg, envOr("THREATX_OIDC_NAME", ""), "oidc_name", "SSO"),
		Issuer:       strings.TrimRight(oidcSetting(pg, envOr("THREATX_OIDC_ISSUER", ""), "oidc_issuer", ""), "/"),
		ClientID:     oidcSetting(pg, envOr("THREATX_OIDC_CLIENT_ID", ""), "oidc_client_id", ""),
		ClientSecret: oidcSetting(pg, envOr("THREATX_OIDC_CLIENT_SECRET", ""), "oidc_client_secret", ""),
		RedirectURL:  oidcSetting(pg, envOr("THREATX_OIDC_REDIRECT_URL", ""), "oidc_redirect_url", ""),
		DefaultRole:  oidcSetting(pg, envOr("THREATX_OIDC_DEFAULT_ROLE", ""), "oidc_default_role", db.RoleReadonly),
		AdminGroup:   oidcSetting(pg, envOr("THREATX_OIDC_ADMIN_GROUP", ""), "oidc_admin_group", ""),
		Scopes:       oidcSetting(pg, envOr("THREATX_OIDC_SCOPES", ""), "oidc_scopes", "openid profile email"),
	}
	if !db.ValidRole(cfg.DefaultRole) {
		cfg.DefaultRole = db.RoleReadonly
	}
	ok := cfg.Issuer != "" && cfg.ClientID != "" && cfg.ClientSecret != ""
	return cfg, ok
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(getenv(k)); v != "" {
		return v
	}
	return def
}

var getenv = func(k string) string { return envString(k) }

func envString(k string) string {
	// isolated for tests via t.Setenv
	return strings.TrimSpace(lookupEnv(k))
}

type oidcState struct {
	Verifier    string
	Nonce       string
	RedirectURI string
	Expires     time.Time
}

var (
	oidcStateMu sync.Mutex
	oidcStates  = map[string]oidcState{}
)

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.oidcConfig()
	if !ok {
		writeErr(w, 503, "SSO is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	disc, err := oidcDiscover(ctx, cfg.Issuer)
	if err != nil {
		writeErr(w, 502, "SSO discovery failed: "+err.Error())
		return
	}
	state, err := randomToken(16)
	if err != nil {
		writeErr(w, 500, "state generation failed")
		return
	}
	nonce, _ := randomToken(16)
	redirect := cfg.RedirectURL
	if redirect == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		redirect = scheme + "://" + r.Host + "/api/auth/oidc/callback"
	}
	oidcStateMu.Lock()
	for k, st := range oidcStates {
		if time.Now().After(st.Expires) {
			delete(oidcStates, k)
		}
	}
	oidcStates[state] = oidcState{Nonce: nonce, RedirectURI: redirect, Expires: time.Now().Add(10 * time.Minute)}
	oidcStateMu.Unlock()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", cfg.Scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	http.Redirect(w, r, disc.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
}

type oidcDiscovery struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	Issuer                string `json:"issuer"`
}

func oidcDiscover(ctx context.Context, issuer string) (*oidcDiscovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("discovery HTTP %d", resp.StatusCode)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return nil, err
	}
	if d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSURI == "" {
		return nil, errors.New("incomplete discovery document")
	}
	return &d, nil
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.oidcConfig()
	if !ok {
		writeErr(w, 503, "SSO is not configured")
		return
	}
	if errCode := r.URL.Query().Get("error"); errCode != "" {
		writeErr(w, 401, "SSO provider rejected login: "+errCode)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	oidcStateMu.Lock()
	st, found := oidcStates[state]
	if found {
		delete(oidcStates, state)
	}
	oidcStateMu.Unlock()
	if !found || state == "" || time.Now().After(st.Expires) {
		writeErr(w, 400, "invalid or expired SSO state")
		return
	}
	if code == "" {
		writeErr(w, 400, "missing authorization code")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	disc, err := oidcDiscover(ctx, cfg.Issuer)
	if err != nil {
		writeErr(w, 502, "SSO discovery failed: "+err.Error())
		return
	}
	idToken, err := oidcExchange(ctx, disc.TokenEndpoint, cfg, code, st.RedirectURI)
	if err != nil {
		writeErr(w, 502, "SSO token exchange failed: "+err.Error())
		return
	}
	claims, err := oidcVerifyIDToken(ctx, disc, cfg, idToken)
	if err != nil {
		writeErr(w, 401, "SSO identity token rejected: "+err.Error())
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	u, err := s.oidcProvisionUser(cfg, claims)
	if err != nil {
		writeErr(w, 500, "SSO account provisioning failed: "+err.Error())
		return
	}
	if u.Disabled {
		writeErr(w, 403, "account is disabled")
		return
	}
	tok, err := signUserJWT(s.jwtKey, *u)
	if err != nil {
		writeErr(w, 500, "token generation failed")
		return
	}
	s.auditEvent(u.Username, u.Role, "auth.login", u.Username, map[string]any{"ok": true, "via": "oidc"})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>ThreatX SSO</title><script>try{localStorage.setItem("threatx_token",%q);document.cookie="threatx_token=1; path=/; max-age=604800; SameSite=Lax";}catch(e){}location.replace("/");</script><p>Signing in…</p>`, tok)
}

func oidcExchange(ctx context.Context, tokenEndpoint string, cfg oidcConfig, code, redirectURI string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(cfg.ClientID, cfg.ClientSecret)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("token endpoint HTTP %d", resp.StatusCode)
	}
	var out struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	if out.IDToken == "" {
		return "", errors.New("token response has no id_token")
	}
	return out.IDToken, nil
}

type oidcClaims struct {
	Subject           string
	Email             string
	PreferredUsername string
	Name              string
	Groups            []string
}

func oidcVerifyIDToken(ctx context.Context, disc *oidcDiscovery, cfg oidcConfig, raw string) (*oidcClaims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id_token")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("bad id_token header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(headerRaw, &hdr) != nil || hdr.Alg != "RS256" {
		return nil, errors.New("unsupported id_token algorithm")
	}
	pub, err := oidcFetchKey(ctx, disc.JWKSURI, hdr.Kid)
	if err != nil {
		return nil, err
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("bad id_token signature encoding")
	}
	sum := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("invalid id_token signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("bad id_token payload")
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, err
	}
	if iss, _ := m["iss"].(string); strings.TrimRight(iss, "/") != strings.TrimRight(cfg.Issuer, "/") && strings.TrimRight(disc.Issuer, "/") != strings.TrimRight(iss, "/") {
		return nil, errors.New("issuer mismatch")
	}
	if !audienceContains(m["aud"], cfg.ClientID) {
		return nil, errors.New("audience mismatch")
	}
	if exp, ok := m["exp"].(float64); !ok || time.Now().Unix() >= int64(exp) {
		return nil, errors.New("id_token expired")
	}
	c := &oidcClaims{}
	c.Subject, _ = m["sub"].(string)
	if c.Subject == "" {
		return nil, errors.New("id_token has no subject")
	}
	c.Email, _ = m["email"].(string)
	c.PreferredUsername, _ = m["preferred_username"].(string)
	c.Name, _ = m["name"].(string)
	switch g := m["groups"].(type) {
	case []any:
		for _, v := range g {
			if s, ok := v.(string); ok {
				c.Groups = append(c.Groups, s)
			}
		}
	case string:
		c.Groups = strings.Fields(g)
	}
	return c, nil
}

func audienceContains(aud any, clientID string) bool {
	switch a := aud.(type) {
	case string:
		return a == clientID
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

func oidcFetchKey(ctx context.Context, jwksURI, kid string) (*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("JWKS HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (kid != "" && k.Kid != kid) {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		if e == 0 {
			continue
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil
	}
	return nil, errors.New("no matching JWKS RSA key")
}

func (s *Server) oidcProvisionUser(cfg oidcConfig, claims *oidcClaims) (*db.User, error) {
	u, err := s.m.pg.UserByOIDCSubject(claims.Subject)
	if err != nil {
		return nil, err
	}
	role := cfg.DefaultRole
	if cfg.AdminGroup != "" {
		for _, g := range claims.Groups {
			if g == cfg.AdminGroup {
				role = db.RoleAdmin
				break
			}
		}
	}
	if u != nil {
		return u, nil
	}
	base := claims.PreferredUsername
	if base == "" && claims.Email != "" {
		base = strings.SplitN(claims.Email, "@", 2)[0]
	}
	if base == "" {
		base = "oidc-" + claims.Subject
	}
	username, ok := db.NormalizeUsername(base)
	if !ok || username == authUsername {
		suffix, _ := randomToken(3)
		username = "oidc-" + suffix
	}
	if existing, err := s.m.pg.UserByUsername(username); err != nil {
		return nil, err
	} else if existing != nil {
		suffix, _ := randomToken(3)
		username = username + "-" + suffix
	}
	u, err = s.m.pg.CreateOIDCUser(username, claims.Email, claims.Subject, role)
	if err != nil {
		return nil, err
	}
	return u, nil
}

// engagementScopeDenied enforces per-engagement access on task and engagement
// routes for engagement-restricted callers.
func (s *Server) engagementScopeDenied(r *http.Request, id Identity) string {
	if !id.Restricted || id.Role == db.RoleAdmin {
		return ""
	}
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/engagements/") {
		rest := strings.TrimPrefix(p, "/api/engagements/")
		seg := strings.SplitN(rest, "/", 2)[0]
		if engID, err := parseInt64(seg); err == nil {
			if !id.allowsEngagement(engID) {
				return "engagement access is not granted to this account"
			}
		}
		return ""
	}
	if strings.HasPrefix(p, "/api/tasks/") {
		rest := strings.TrimPrefix(p, "/api/tasks/")
		seg := strings.SplitN(rest, "/", 2)[0]
		if seg == "import" || seg == "archive" || seg == "" {
			return ""
		}
		taskID, err := parseInt64(seg)
		if err != nil {
			return ""
		}
		if s.m == nil || s.m.pg == nil {
			return "task scope is unavailable"
		}
		task, err := s.m.pg.GetTask(taskID)
		if err != nil {
			return "task scope lookup failed"
		}
		if task == nil {
			return ""
		}
		if !id.allowsTaskEngagement(task.EngagementID) {
			return "task engagement access is not granted to this account"
		}
	}
	return ""
}

func parseInt64(s string) (int64, error) {
	var n int64
	if s == "" {
		return 0, errors.New("empty")
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, errors.New("not numeric")
		}
		n = n*10 + int64(ch-'0')
	}
	return n, nil
}
