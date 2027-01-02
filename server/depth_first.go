package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// HighSignalRoute classifies a route as a depth-first verification target
// (auth/login, checkout/payment, GraphQL/OpenAPI spec, admin endpoint).
// Returns (matched, action_category, reason).
func HighSignalRoute(method, rawURL string) (bool, string, string) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false, "", ""
	}
	p := strings.ToLower(strings.TrimSpace(u.Path))
	if p == "" {
		p = "/"
	}
	hit := func(needles ...string) bool {
		for _, n := range needles {
			if strings.Contains(p, n) {
				return true
			}
		}
		return false
	}
	switch {
	case hit("/admin", "/wp-admin", "/manage", "/dashboard/admin", "/internal/admin"):
		return true, "access_control", "admin endpoint"
	case hit("/login", "/signin", "/sign-in", "/auth", "/oauth", "/sso", "/register", "/signup", "/password", "/mfa"):
		return true, "auth_check", "auth/login route"
	case hit("/checkout", "/payment", "/pay/", "/billing", "/cart", "/order", "/refund"):
		return true, "business_logic", "checkout/payment route"
	case p == "/graphql" || strings.Contains(p, "/graphql") || hit("/swagger", "/openapi", "/api-docs", "/swagger.json", "/openapi.json", ".well-known/openapi"):
		return true, "config_audit", "GraphQL/OpenAPI spec"
	}
	return false, "", ""
}

// enqueueDepthFirstIntent creates one high-priority targeted verification
// intent for a high-signal anchored route, passing through completed-action and
// open-intent dedup. Returns the new intent id (0 when skipped).
func enqueueDepthFirstIntent(ts *db.ExplorationStore, taskID int64, rawURL, method, category, reason string) int64 {
	if ts == nil || ts.DB() == nil {
		return 0
	}
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if taskID <= 0 {
		if id, err := ts.TaskID(); err == nil {
			taskID = id
		}
	}
	assetKey := db.NormalizeCompletedAssetKey(nil, rawURL)
	dedupKey := db.CompletedActionDedupKey(assetKey, category)
	if taskID > 0 {
		if row, err := ts.DB().GetActiveCompletedAction(taskID, dedupKey); err == nil && row != nil {
			return 0
		}
	}
	// Skip when an open/running/paused intent already targets the same canonical key.
	if nodes, err := ts.ListByKind(db.KindIntent, 300); err == nil {
		for _, n := range nodes {
			if n == nil {
				continue
			}
			switch n.State {
			case "open", "running", "paused":
			default:
				continue
			}
			var p map[string]any
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			if k, _ := p["dedup_key"].(string); k == dedupKey {
				return 0
			}
		}
	}
	summary := fmt.Sprintf("Verify depth-first high-signal %s %s (%s): test targeted authorization/authentication/business-logic controls (serves the task goal)", method, strings.TrimRight(rawURL, "/"), reason)
	payload := map[string]any{
		"summary":         summary,
		"source":          "depth_first_trigger",
		"trigger_reason":  reason,
		"method":          method,
		"url":             rawURL,
		"action_category": category,
		"asset_key":       assetKey,
		"dedup_key":       dedupKey,
		"depth_first":     true,
	}
	id, err := ts.AddIntent(payload, 9, nil, "system")
	if err != nil {
		return 0
	}
	if origin, _ := ts.OriginFactID(); origin > 0 {
		_ = ts.Link(origin, db.RelDerivedFrom, id)
	}
	return id
}

// depthFirstForRoute resolves a possibly-relative route URL against base and
// enqueues the targeted intent when it is high-signal.
func depthFirstForRoute(ts *db.ExplorationStore, taskID int64, base, routeURL, method string) int64 {
	raw := strings.TrimSpace(routeURL)
	if raw == "" {
		return 0
	}
	if u, err := url.Parse(raw); err != nil || u.Host == "" {
		if b, err := url.Parse(base); err == nil {
			if r, err := url.Parse(raw); err == nil {
				raw = b.ResolveReference(r).String()
			}
		}
	}
	ok, cat, reason := HighSignalRoute(method, raw)
	if !ok {
		return 0
	}
	return enqueueDepthFirstIntent(ts, taskID, raw, method, cat, reason)
}

func taskIDFromString(id string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil {
		return 0
	}
	return n
}
