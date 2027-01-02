package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// IdentityReplayRequest is one structured request to replay under a role.
type IdentityReplayRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// IdentityRoleResponse is the response observed for one role. TrafficRef is the
// server-verified captured exchange id, when available.
type IdentityRoleResponse struct {
	Role       string            `json:"role"`
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
	TrafficRef string            `json:"traffic_ref,omitempty"`
	DurationMS int64             `json:"duration_ms,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// IdentityReplayFunc replays req under role ("unauth" = no credentials).
type IdentityReplayFunc func(ctx context.Context, role string, req IdentityReplayRequest) (IdentityRoleResponse, error)

// DiffIdentityInput is the request plus role set to compare.
type DiffIdentityInput struct {
	Method          string
	URL             string
	Headers         map[string]string
	Body            []byte
	Roles           []string
	ObjectOwnerRole string
}

// IdentityDiffResult is the compact structural access-control diff.
type IdentityDiffResult struct {
	Method                string                          `json:"method"`
	URL                   string                          `json:"url"`
	Roles                 []string                        `json:"roles"`
	ObjectOwnerRole       string                          `json:"object_owner_role,omitempty"`
	StatusMatrix          map[string]int                  `json:"status_matrix"`
	Responses             map[string]IdentityRoleResponse `json:"responses,omitempty"`
	BodySimilarity        map[string]float64              `json:"body_similarity_to_owner,omitempty"`
	SensitiveFieldOverlap map[string][]string             `json:"sensitive_field_overlap,omitempty"`
	Verdict               string                          `json:"verdict"`
	Reason                string                          `json:"reason"`
}

var (
	volatileTimeRe      = regexp.MustCompile(`(?i)\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	volatileRequestIDRe = regexp.MustCompile(`(?i)("?)(?:request[_ -]?id|req[_ -]?id|trace[_ -]?id|span[_ -]?id|x-request-id)("?\s*[:=]\s*"?)[^"\s,}]+`)
	volatileNonceRe     = regexp.MustCompile(`(?i)("?)(?:nonce|csrf[_ -]?token|state)("?\s*[:=]\s*"?)[^"\s,}]+`)
	volatileLongHexRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{24,}\b`)
	volatileLongNumRe   = regexp.MustCompile(`\b1[6-9]\d{11}\b`)
	sensitiveFieldNames = map[string]bool{
		"email": true, "phone": true, "address": true, "ssn": true, "national_id": true,
		"balance": true, "account": true, "account_number": true, "iban": true, "card": true,
		"role": true, "roles": true, "is_admin": true, "admin": true, "permissions": true,
		"token": true, "secret": true, "api_key": true, "password": true, "password_hash": true,
		"owner_id": true, "user_id": true, "tenant_id": true, "org_id": true, "salary": true,
		"dob": true, "birthdate": true, "credit_card": true, "session": true,
	}
)

// NormalizeVolatileBody strips timestamps, request ids, nonces and long random
// hex values so structural comparison ignores per-request noise.
func NormalizeVolatileBody(body string) string {
	b := volatileTimeRe.ReplaceAllString(body, "<time>")
	b = volatileRequestIDRe.ReplaceAllString(b, `${1}request_id${2}<id>`)
	b = volatileNonceRe.ReplaceAllString(b, `${1}nonce${2}<nonce>`)
	b = volatileLongNumRe.ReplaceAllString(b, "<ts>")
	b = volatileLongHexRe.ReplaceAllString(b, "<hex>")
	return b
}

func flattenJSON(prefix string, v any, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flattenJSON(key, val, out)
		}
	case []any:
		for i, val := range x {
			key := fmt.Sprintf("%s[%d]", prefix, i)
			flattenJSON(key, val, out)
		}
	default:
		out[prefix] = fmt.Sprintf("%v", x)
	}
}

func parseBodyFields(body string) map[string]string {
	trim := strings.TrimSpace(body)
	if trim == "" {
		return map[string]string{}
	}
	var doc any
	if json.Unmarshal([]byte(trim), &doc) == nil {
		out := map[string]string{}
		flattenJSON("", doc, out)
		return out
	}
	// Form-encoded fallback.
	if strings.Contains(trim, "=") && !strings.ContainsAny(trim, "{}<>") {
		out := map[string]string{}
		for _, part := range strings.Split(trim, "&") {
			k, v, ok := strings.Cut(part, "=")
			if ok && strings.TrimSpace(k) != "" {
				out[strings.TrimSpace(k)] = v
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return map[string]string{"body": NormalizeVolatileBody(trim)}
}

func fieldBase(key string) string {
	if i := strings.LastIndexAny(key, ".["); i >= 0 {
		key = key[i+1:]
	}
	key = strings.TrimRight(key, "]")
	return strings.ToLower(strings.TrimSpace(key))
}

func sensitiveFields(fields map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range fields {
		base := fieldBase(k)
		if sensitiveFieldNames[base] || strings.Contains(base, "email") || strings.Contains(base, "token") || strings.Contains(base, "secret") {
			if strings.TrimSpace(v) != "" && v != "<nil>" {
				out[k] = v
			}
		}
	}
	return out
}

func bodySimilarity(a, b string) float64 {
	fa, fb := parseBodyFields(a), parseBodyFields(b)
	if len(fa) == 0 && len(fb) == 0 {
		return 1.0
	}
	if len(fa) == 0 || len(fb) == 0 {
		return 0
	}
	inter := 0
	for k, va := range fa {
		if vb, ok := fb[k]; ok && strings.TrimSpace(va) == strings.TrimSpace(vb) {
			inter++
		}
	}
	union := len(fa) + len(fb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func isSuccessStatus(status int) bool { return status >= 200 && status < 300 }

// DiffIdentity compares role responses and returns a deterministic access-control
// verdict: likely_idor_bola | likely_missing_auth | likely_priv_esc |
// properly_isolated | inconclusive.
func DiffIdentity(ctx context.Context, replay IdentityReplayFunc, in DiffIdentityInput) IdentityDiffResult {
	res := IdentityDiffResult{
		Method: strings.ToUpper(strings.TrimSpace(in.Method)), URL: strings.TrimSpace(in.URL),
		ObjectOwnerRole: strings.TrimSpace(in.ObjectOwnerRole),
		StatusMatrix:    map[string]int{}, Responses: map[string]IdentityRoleResponse{},
		BodySimilarity: map[string]float64{}, SensitiveFieldOverlap: map[string][]string{},
		Verdict: "inconclusive",
	}
	if res.Method == "" {
		res.Method = http.MethodGet
	}
	roles := make([]string, 0, len(in.Roles))
	seen := map[string]bool{}
	for _, r := range in.Roles {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		roles = append(roles, r)
	}
	sort.Strings(roles)
	res.Roles = roles
	if replay == nil || len(roles) == 0 || res.URL == "" {
		res.Reason = "missing replay executor, roles, or URL"
		return res
	}
	req := IdentityReplayRequest{Method: res.Method, URL: res.URL, Headers: in.Headers, Body: in.Body}
	for _, role := range roles {
		resp, err := replay(ctx, role, req)
		if err != nil {
			resp = IdentityRoleResponse{Role: role, Error: err.Error()}
		}
		resp.Role = role
		res.StatusMatrix[role] = resp.Status
		res.Responses[role] = resp
	}
	owner := res.ObjectOwnerRole
	if owner == "" {
		for _, r := range roles {
			if r != "unauth" && isSuccessStatus(res.StatusMatrix[r]) {
				owner = r
				break
			}
		}
		res.ObjectOwnerRole = owner
	}
	ownerResp, hasOwner := res.Responses[owner]
	if !hasOwner {
		for _, r := range roles {
			if isSuccessStatus(res.StatusMatrix[r]) {
				ownerResp, hasOwner = res.Responses[r], true
				if res.ObjectOwnerRole == "" {
					res.ObjectOwnerRole = r
				}
				break
			}
		}
	}
	ownerFields := parseBodyFields(ownerResp.Body)
	ownerSensitive := sensitiveFields(ownerFields)
	for _, role := range roles {
		if role == res.ObjectOwnerRole {
			continue
		}
		r := res.Responses[role]
		sim := bodySimilarity(r.Body, ownerResp.Body)
		res.BodySimilarity[role] = sim
		rf := sensitiveFields(parseBodyFields(r.Body))
		var overlap []string
		for k, av := range ownerSensitive {
			if bv, ok := rf[k]; ok && strings.TrimSpace(av) == strings.TrimSpace(bv) {
				overlap = append(overlap, k)
			}
		}
		sort.Strings(overlap)
		if len(overlap) > 0 {
			res.SensitiveFieldOverlap[role] = overlap
		}
	}
	// Verdict precedence.
	unauth, hasUnauth := res.Responses["unauth"]
	if hasUnauth && isSuccessStatus(unauth.Status) && unauth.Error == "" {
		sim := res.BodySimilarity["unauth"]
		if hasOwner && isSuccessStatus(ownerResp.Status) {
			if sim >= 0.5 || len(res.SensitiveFieldOverlap["unauth"]) > 0 || strings.TrimSpace(unauth.Body) != "" {
				res.Verdict = "likely_missing_auth"
				res.Reason = fmt.Sprintf("unauthenticated request succeeded with HTTP %d and overlaps authenticated data", unauth.Status)
				return res
			}
		} else if strings.TrimSpace(unauth.Body) != "" && len(sensitiveFields(parseBodyFields(unauth.Body))) > 0 {
			res.Verdict = "likely_missing_auth"
			res.Reason = fmt.Sprintf("unauthenticated request succeeded with sensitive data (HTTP %d)", unauth.Status)
			return res
		}
	}
	adminishURL := strings.Contains(strings.ToLower(res.URL), "/admin") || strings.Contains(strings.ToLower(res.URL), "/internal") || strings.Contains(strings.ToLower(res.URL), "/manage")
	for _, role := range roles {
		if role == "unauth" || role == res.ObjectOwnerRole {
			continue
		}
		r := res.Responses[role]
		if !isSuccessStatus(r.Status) || r.Error != "" {
			continue
		}
		overlap := len(res.SensitiveFieldOverlap[role])
		sim := res.BodySimilarity[role]
		if (strings.EqualFold(res.ObjectOwnerRole, "admin") && role != "admin") || (adminishURL && !strings.Contains(strings.ToLower(role), "admin") && overlap > 0) {
			res.Verdict = "likely_priv_esc"
			res.Reason = fmt.Sprintf("role %q accessed a privileged/owner-admin resource with HTTP %d (sensitive overlap=%d)", role, r.Status, overlap)
			return res
		}
		if res.ObjectOwnerRole != "" && (sim >= 0.5 || overlap > 0) {
			res.Verdict = "likely_idor_bola"
			res.Reason = fmt.Sprintf("role %q received owner %q data with HTTP %d (similarity=%.2f, sensitive overlap=%d)", role, res.ObjectOwnerRole, r.Status, sim, overlap)
			return res
		}
	}
	// Properly isolated: owner succeeds and every other role is denied/unauth,
	// or all roles denied.
	anySuccess, anyDeniedOther := false, false
	for _, role := range roles {
		st := res.StatusMatrix[role]
		if isSuccessStatus(st) {
			anySuccess = true
		}
		if role != res.ObjectOwnerRole && role != "unauth" && (st == http.StatusUnauthorized || st == http.StatusForbidden) {
			anyDeniedOther = true
		}
	}
	if !anySuccess || (hasOwner && isSuccessStatus(ownerResp.Status) && anyDeniedOther) {
		res.Verdict = "properly_isolated"
		res.Reason = "non-owner roles did not receive the owner's data"
		return res
	}
	if len(roles) == 2 && res.StatusMatrix["unauth"] == http.StatusForbidden || res.StatusMatrix["unauth"] == http.StatusUnauthorized {
		res.Verdict = "properly_isolated"
		res.Reason = "unauthenticated access denied"
		return res
	}
	res.Reason = "responses did not match a deterministic access-control verdict"
	return res
}
