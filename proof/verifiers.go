package proof

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/identity"
)

// VerifyRequest is one deterministic HTTP request replayed by a verifier.
type VerifyRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
	Role    string // optional SessionVault role handle; "unauth" means no credentials
}

// VerifyResponse is the replayed response plus the server-captured traffic id.
type VerifyResponse struct {
	Status     int
	Headers    map[string]string
	Body       string
	DurationMS int64
	TrafficRef string
	Error      string
}

// VerifierReplay replays req through traffic/replay.go (with scope/pace/vault).
type VerifierReplay func(ctx context.Context, req VerifyRequest) (VerifyResponse, error)

// VerifierResult is the deterministic verification trace for one finding class.
type VerifierResult struct {
	Verifier    string         `json:"verifier"`
	Verdict     string         `json:"verdict"` // verified | not_vulnerable | inconclusive
	Vulnerable  bool           `json:"vulnerable"`
	Confidence  string         `json:"confidence"`
	Reason      string         `json:"reason"`
	TrafficRefs []string       `json:"traffic_refs,omitempty"`
	Evidence    []string       `json:"evidence,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
	Trials      int            `json:"trials"`
}

func verifierResult(name string) VerifierResult {
	return VerifierResult{Verifier: name, Verdict: "inconclusive", Confidence: "low", Details: map[string]any{}}
}

func addRef(res *VerifierResult, ref string) {
	if ref == "" {
		return
	}
	for _, x := range res.TrafficRefs {
		if x == ref {
			return
		}
	}
	res.TrafficRefs = append(res.TrafficRefs, ref)
}

func replayOne(ctx context.Context, replay VerifierReplay, req VerifyRequest) VerifyResponse {
	res, err := replay(ctx, req)
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

func cloneHeaders(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

func normalizeVerifyBody(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	// Remove tokens likely reflected from the payload to avoid false differences.
	s = regexp.MustCompile(`\b[0-9a-f]{16,}\b`).ReplaceAllString(s, "<hex>")
	return s
}

func bodyDiffRatio(a, b string) float64 {
	na, nb := normalizeVerifyBody(a), normalizeVerifyBody(b)
	if na == nb {
		return 0
	}
	if len(na) == 0 || len(nb) == 0 {
		return 1
	}
	// token-level Jaccard distance
	ta := strings.Fields(na)
	tb := strings.Fields(nb)
	set := map[string]bool{}
	for _, t := range ta {
		set[t] = true
	}
	inter := 0
	for _, t := range tb {
		if set[t] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 0
	}
	return 1 - float64(inter)/float64(union)
}

var sqlErrorPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)you have an error in your sql syntax`),
	regexp.MustCompile(`(?i)sql syntax.*mysql`),
	regexp.MustCompile(`(?i)warning:\s+mysqli|mysql_fetch|mysql_num_rows`),
	regexp.MustCompile(`(?i)postgresql.*error|psqlexception|pg_query\(\)`),
	regexp.MustCompile(`(?i)sqlite_error|sqlite3::|unrecognized token`),
	regexp.MustCompile(`(?i)ora-[0-9]{4,5}|oracle error`),
	regexp.MustCompile(`(?i)unclosed quotation mark|quoted string not properly terminated`),
	regexp.MustCompile(`(?i)syntax error at or near`),
	regexp.MustCompile(`(?i)microsoft ole db.*sql server|odbc sql server driver`),
}

func hasSQLError(body string) bool {
	for _, re := range sqlErrorPatterns {
		if re.MatchString(body) {
			return true
		}
	}
	return false
}

type sqliPoint struct {
	param string
	apply func(v string) (VerifyRequest, bool)
}

func sqliMutationPoints(base VerifyRequest) []sqliPoint {
	var out []sqliPoint
	if u, err := url.Parse(base.URL); err == nil {
		var keys []string
		for k := range u.Query() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			key := k
			out = append(out, sqliPoint{param: "query:" + key, apply: func(v string) (VerifyRequest, bool) {
				uu, err := url.Parse(base.URL)
				if err != nil {
					return VerifyRequest{}, false
				}
				q := uu.Query()
				q.Set(key, v)
				uu.RawQuery = q.Encode()
				r := base
				r.URL = uu.String()
				return r, true
			}})
		}
	}
	// Form-urlencoded body parameters.
	if strings.Contains(base.Body, "=") && !strings.HasPrefix(strings.TrimSpace(base.Body), "{") {
		vals, err := url.ParseQuery(base.Body)
		if err == nil && len(vals) > 0 {
			var keys []string
			for k := range vals {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				key := k
				out = append(out, sqliPoint{param: "body:" + key, apply: func(v string) (VerifyRequest, bool) {
					vv, err := url.ParseQuery(base.Body)
					if err != nil {
						return VerifyRequest{}, false
					}
					vv.Set(key, v)
					r := base
					r.Body = vv.Encode()
					return r, true
				}})
			}
		}
	}
	return out
}

// VerifySQLi runs a deterministic SQL injection verification:
// 3x baseline stability check, paired boolean differential, and error-signature
// confirmation. All requests are replayed through replay.
func VerifySQLi(ctx context.Context, replay VerifierReplay, base VerifyRequest) VerifierResult {
	res := verifierResult("verify_sqli")
	if replay == nil || strings.TrimSpace(base.URL) == "" {
		res.Reason = "missing replay executor or URL"
		return res
	}
	method := base.Method
	if method == "" {
		method = http.MethodGet
		base.Method = method
	}
	// 1. Baseline stability: 3 identical baseline requests must agree.
	var first VerifyResponse
	for i := 0; i < 3; i++ {
		r := replayOne(ctx, replay, base)
		res.Trials++
		if r.Error != "" {
			res.Reason = "baseline request failed: " + r.Error
			return res
		}
		addRef(&res, r.TrafficRef)
		if i == 0 {
			first = r
			continue
		}
		if r.Status != first.Status || bodyDiffRatio(r.Body, first.Body) > 0.02 {
			res.Reason = "baseline response unstable across 3 trials; refusing to verify"
			res.Details["baseline_status"] = []int{first.Status, r.Status}
			return res
		}
	}
	res.Details["baseline_status"] = first.Status
	points := sqliMutationPoints(base)
	if len(points) == 0 {
		res.Reason = "no injectable query/form parameter found for paired differential"
		return res
	}
	if len(points) > 6 {
		points = points[:6]
	}
	for _, point := range points {
		// 2. Error-signature confirmation (preserve original value prefix).
		quotePayload := "'"
		if u, err := url.Parse(base.URL); err == nil && strings.HasPrefix(point.param, "query:") {
			if orig := u.Query().Get(strings.TrimPrefix(point.param, "query:")); orig != "" {
				quotePayload = orig + "'"
			}
		}
		if req, ok := point.apply(quotePayload); ok {
			r := replayOne(ctx, replay, req)
			res.Trials++
			addRef(&res, r.TrafficRef)
			if r.Error == "" && hasSQLError(r.Body) {
				res.Verdict = "verified"
				res.Vulnerable = true
				res.Confidence = "high"
				res.Reason = "SQL error signature observed after single-quote payload on " + point.param
				res.Evidence = append(res.Evidence, "error-signature on "+point.param+" status="+fmt.Sprint(r.Status))
				return res
			}
		}
		// 3. Paired boolean differential.
		truePayload := "' AND '1'='1"
		falsePayload := "' AND '1'='2"
		// Preserve original parameter value prefix if present.
		if u, err := url.Parse(base.URL); err == nil {
			if strings.HasPrefix(point.param, "query:") {
				if orig := u.Query().Get(strings.TrimPrefix(point.param, "query:")); orig != "" {
					truePayload = orig + truePayload
					falsePayload = orig + falsePayload
				}
			}
		}
		reqT, okT := point.apply(truePayload)
		reqF, okF := point.apply(falsePayload)
		if !okT || !okF {
			continue
		}
		respT := replayOne(ctx, replay, reqT)
		respF := replayOne(ctx, replay, reqF)
		res.Trials += 2
		addRef(&res, respT.TrafficRef)
		addRef(&res, respF.TrafficRef)
		if respT.Error != "" || respF.Error != "" {
			continue
		}
		diff := bodyDiffRatio(respT.Body, respF.Body)
		statusDiff := respT.Status != respF.Status
		trueNearBase := respT.Status == first.Status && bodyDiffRatio(respT.Body, first.Body) <= 0.25
		if (statusDiff || diff >= 0.15) && trueNearBase {
			res.Verdict = "verified"
			res.Vulnerable = true
			res.Confidence = "medium"
			res.Reason = fmt.Sprintf("paired boolean differential on %s: true/false status=%d/%d body_diff=%.2f", point.param, respT.Status, respF.Status, diff)
			res.Evidence = append(res.Evidence, fmt.Sprintf("boolean differential %s diff=%.2f", point.param, diff))
			res.Details["differential_param"] = point.param
			return res
		}
	}
	res.Verdict = "not_vulnerable"
	res.Reason = "baseline stable; no SQL error signature or paired boolean differential observed"
	return res
}

// VerifyGraphQL runs deterministic GraphQL checks: introspection, bounded
// alias/batch, field suggestion, and cross-role replay via SessionVault.
func VerifyGraphQL(ctx context.Context, replay VerifierReplay, base VerifyRequest, roles []string) VerifierResult {
	res := verifierResult("verify_graphql")
	if replay == nil || strings.TrimSpace(base.URL) == "" {
		res.Reason = "missing replay executor or URL"
		return res
	}
	base.Method = http.MethodPost
	if base.Headers == nil {
		base.Headers = map[string]string{}
	}
	if _, ok := base.Headers["Content-Type"]; !ok {
		base.Headers["Content-Type"] = "application/json"
	}
	post := func(query string, role string) VerifyResponse {
		body, _ := json.Marshal(map[string]any{"query": query})
		req := base
		req.Body = string(body)
		req.Role = role
		r := replayOne(ctx, replay, req)
		res.Trials++
		addRef(&res, r.TrafficRef)
		return r
	}
	// 1. Introspection.
	intro := post(`{ __schema { queryType { name } types { name kind fields { name } } } }`, base.Role)
	introOK := false
	if intro.Error == "" && intro.Status >= 200 && intro.Status < 300 {
		var doc struct {
			Data struct {
				Schema struct {
					Types []struct {
						Name string `json:"name"`
					} `json:"types"`
				} `json:"__schema"`
			} `json:"data"`
		}
		if json.Unmarshal([]byte(intro.Body), &doc) == nil && len(doc.Data.Schema.Types) > 0 {
			introOK = true
			res.Evidence = append(res.Evidence, fmt.Sprintf("introspection exposed %d types", len(doc.Data.Schema.Types)))
			res.Details["introspection_types"] = len(doc.Data.Schema.Types)
		}
	}
	// 2. Bounded alias/batch check.
	alias := post(`{ a: __typename b: __typename }`, base.Role)
	aliasAccepted := false
	if alias.Error == "" && alias.Status >= 200 && alias.Status < 300 && strings.Contains(alias.Body, `"a"`) && strings.Contains(alias.Body, `"b"`) && strings.Contains(alias.Body, `"data"`) {
		aliasAccepted = true
		res.Evidence = append(res.Evidence, "aliased batch query accepted")
	}
	batchBody, _ := json.Marshal([]map[string]any{{"query": "{ __typename }"}, {"query": "{ __typename }"}})
	batchReq := base
	batchReq.Body = string(batchBody)
	batch := replayOne(ctx, replay, batchReq)
	res.Trials++
	addRef(&res, batch.TrafficRef)
	batchAccepted := batch.Error == "" && batch.Status >= 200 && batch.Status < 300 && strings.HasPrefix(strings.TrimSpace(batch.Body), "[")
	if batchAccepted {
		res.Evidence = append(res.Evidence, "JSON batch query accepted")
	}
	res.Details["alias_batch_accepted"] = aliasAccepted || batchAccepted
	// 3. Field suggestion check.
	sugg := post(`{ threatx_nonexistent_field_98765 }`, base.Role)
	suggestion := false
	if sugg.Error == "" && strings.Contains(strings.ToLower(sugg.Body), "did you mean") {
		suggestion = true
		res.Evidence = append(res.Evidence, "field-suggestion error leaks schema names")
	}
	res.Details["field_suggestion"] = suggestion
	// 4. Cross-role replay.
	if len(roles) == 0 {
		roles = []string{base.Role}
		if base.Role == "" {
			roles = []string{"unauth"}
		}
	}
	crossRoleLeak := false
	roleStatus := map[string]int{}
	for _, role := range roles {
		if role == "" {
			continue
		}
		r := post(`{ __typename }`, role)
		roleStatus[role] = r.Status
		if r.Error == "" && r.Status >= 200 && r.Status < 300 && strings.Contains(r.Body, `"data"`) {
			if role == "unauth" || role != base.Role && base.Role != "" {
				// Only a leak when another role inherits the same response as an authenticated baseline.
				if role == "unauth" {
					crossRoleLeak = true
				} else if base.Role != "" && role != base.Role {
					// compare with baseline role response
					baseResp := post(`{ __typename }`, base.Role)
					if bodyDiffRatio(baseResp.Body, r.Body) <= 0.2 {
						crossRoleLeak = true
					}
				}
			}
		}
	}
	res.Details["role_status"] = roleStatus
	res.Details["cross_role_leak"] = crossRoleLeak
	if crossRoleLeak {
		res.Evidence = append(res.Evidence, "cross-role replay returned the authenticated GraphQL response")
	}
	if introOK || aliasAccepted || batchAccepted || suggestion || crossRoleLeak {
		res.Verdict = "verified"
		res.Vulnerable = true
		res.Confidence = "high"
		reasons := []string{}
		if introOK {
			reasons = append(reasons, "introspection enabled")
		}
		if aliasAccepted || batchAccepted {
			reasons = append(reasons, "alias/batch queries accepted")
		}
		if suggestion {
			reasons = append(reasons, "field suggestions exposed")
		}
		if crossRoleLeak {
			reasons = append(reasons, "cross-role response leak")
		}
		res.Reason = strings.Join(reasons, "; ")
		return res
	}
	res.Verdict = "not_vulnerable"
	res.Reason = "introspection blocked, alias/batch rejected, no field suggestion or cross-role leak"
	return res
}

// JWTOIDCOptions configures the JWT/OIDC deterministic verifier.
type JWTOIDCOptions struct {
	Token               string
	AuthorizationHeader string
	IssuerURL           string
	AuthorizeURL        string
	ClientID            string
	RedirectURIs        []string
	Scope               string
	TestExpired         bool
}

func bearerRequest(base VerifyRequest, token string) VerifyRequest {
	req := base
	req.Headers = cloneHeaders(base.Headers)
	hdr := "Authorization"
	if req.Headers["Authorization"] != "" {
		hdr = "Authorization"
	}
	req.Headers[hdr] = "Bearer " + token
	req.Role = "" // credentials are supplied explicitly
	return req
}

// VerifyJWTOIDC runs offline/live checks for alg=none, empty signature,
// expired-token handling, JWT header claims and OAuth/OIDC state/PKCE/redirect
// validation.
func VerifyJWTOIDC(ctx context.Context, replay VerifierReplay, base VerifyRequest, opts JWTOIDCOptions) VerifierResult {
	res := verifierResult("verify_jwt_oidc")
	token := strings.TrimSpace(opts.Token)
	info := identity.InspectJWT(token)
	res.Details["jwt"] = map[string]any{"algorithm": info.Algorithm, "expired": info.Expired, "findings": info.Findings}
	for _, f := range info.Findings {
		if strings.Contains(f.Kind, "alg_none") || strings.Contains(f.Kind, "jku") || strings.Contains(f.Kind, "x5u") || strings.Contains(f.Kind, "kid") {
			res.Evidence = append(res.Evidence, f.Kind+": "+f.Detail)
		}
	}
	if replay != nil && strings.TrimSpace(base.URL) != "" && token != "" {
		// Baseline original token (when not expired, this is a control).
		orig := replayOne(ctx, replay, bearerRequest(base, token))
		res.Trials++
		addRef(&res, orig.TrafficRef)
		res.Details["original_status"] = orig.Status
		// alg=none acceptance.
		if forged, err := identity.NoneToken(token); err == nil {
			r := replayOne(ctx, replay, bearerRequest(base, forged))
			res.Trials++
			addRef(&res, r.TrafficRef)
			res.Details["alg_none_status"] = r.Status
			if r.Error == "" && r.Status >= 200 && r.Status < 300 {
				res.Verdict = "verified"
				res.Vulnerable = true
				res.Confidence = "critical"
				res.Reason = fmt.Sprintf("endpoint accepted unsigned alg=none JWT (HTTP %d)", r.Status)
				res.Evidence = append(res.Evidence, "alg=none accepted")
				return res
			}
		}
		// Empty-signature acceptance (keep header alg, empty sig).
		parts := strings.Split(token, ".")
		if len(parts) >= 2 {
			emptySig := parts[0] + "." + parts[1] + "."
			r := replayOne(ctx, replay, bearerRequest(base, emptySig))
			res.Trials++
			addRef(&res, r.TrafficRef)
			res.Details["empty_signature_status"] = r.Status
			if r.Error == "" && r.Status >= 200 && r.Status < 300 {
				res.Verdict = "verified"
				res.Vulnerable = true
				res.Confidence = "high"
				res.Reason = fmt.Sprintf("endpoint accepted JWT with empty signature (HTTP %d)", r.Status)
				res.Evidence = append(res.Evidence, "empty-signature JWT accepted")
				return res
			}
		}
		// Expired-token handling.
		if info.Expired || opts.TestExpired {
			expiredTok := token
			if opts.TestExpired && !info.Expired && len(parts) >= 2 {
				if pb, err := decodeJWTPart(parts[1]); err == nil {
					var payload map[string]any
					if json.Unmarshal(pb, &payload) == nil {
						payload["exp"] = 1
						if raw, err := json.Marshal(payload); err == nil {
							expiredTok = parts[0] + "." + encodeJWTPart(raw) + "." + strings.Join(parts[2:], ".")
						}
					}
				}
			}
			r := replayOne(ctx, replay, bearerRequest(base, expiredTok))
			res.Trials++
			addRef(&res, r.TrafficRef)
			res.Details["expired_token_status"] = r.Status
			if r.Error == "" && r.Status >= 200 && r.Status < 300 {
				res.Verdict = "verified"
				res.Vulnerable = true
				res.Confidence = "high"
				res.Reason = fmt.Sprintf("endpoint accepted expired JWT (HTTP %d)", r.Status)
				res.Evidence = append(res.Evidence, "expired JWT accepted")
				return res
			}
		}
	}
	// OAuth/OIDC redirect/state/PKCE checks via replay only.
	if opts.AuthorizeURL != "" && replay != nil {
		if _, err := url.Parse(opts.AuthorizeURL); err == nil {
			for _, ruri := range opts.RedirectURIs {
				if res.Trials >= 12 {
					break
				}
				u, err := url.Parse(opts.AuthorizeURL)
				if err != nil {
					continue
				}
				q := u.Query()
				q.Set("response_type", "code")
				q.Set("client_id", opts.ClientID)
				q.Set("redirect_uri", ruri)
				q.Set("state", "threatx-state-1")
				if opts.Scope != "" {
					q.Set("scope", opts.Scope)
				}
				u.RawQuery = q.Encode()
				req := VerifyRequest{Method: http.MethodGet, URL: u.String()}
				r := replayOne(ctx, replay, req)
				res.Trials++
				addRef(&res, r.TrafficRef)
				loc := r.Headers["Location"]
				if loc == "" {
					loc = r.Headers["location"]
				}
				if r.Error == "" && r.Status >= 300 && r.Status < 400 && loc != "" {
					lu, _ := url.Parse(loc)
					wu, _ := url.Parse(ruri)
					if lu != nil && wu != nil && lu.Host != "" && !strings.EqualFold(lu.Host, wu.Host) {
						res.Verdict = "verified"
						res.Vulnerable = true
						res.Confidence = "high"
						res.Reason = fmt.Sprintf("OAuth redirect_uri %q redirected to unexpected host %s", ruri, lu.Host)
						res.Evidence = append(res.Evidence, "open redirect via redirect_uri")
						return res
					}
				}
			}
		}
	}
	if opts.IssuerURL != "" && replay != nil {
		discURL := strings.TrimRight(opts.IssuerURL, "/") + "/.well-known/openid-configuration"
		r := replayOne(ctx, replay, VerifyRequest{Method: http.MethodGet, URL: discURL})
		res.Trials++
		addRef(&res, r.TrafficRef)
		if r.Error == "" && r.Status == 200 {
			var doc map[string]any
			if json.Unmarshal([]byte(r.Body), &doc) == nil {
				res.Details["oidc"] = map[string]any{"issuer": doc["issuer"], "authorization_endpoint": doc["authorization_endpoint"], "token_endpoint": doc["token_endpoint"], "pkce": doc["code_challenge_methods_supported"]}
				authEP, _ := doc["authorization_endpoint"].(string)
				if authEP != "" && strings.HasPrefix(strings.ToLower(authEP), "http://") {
					res.Verdict = "verified"
					res.Vulnerable = true
					res.Confidence = "medium"
					res.Reason = "OIDC discovery advertises non-HTTPS authorization_endpoint"
					res.Evidence = append(res.Evidence, "OIDC HTTP endpoint")
					return res
				}
				if pkce, ok := doc["code_challenge_methods_supported"].([]any); ok {
					hasS256 := false
					for _, v := range pkce {
						if s, _ := v.(string); strings.EqualFold(s, "S256") {
							hasS256 = true
						}
					}
					if !hasS256 {
						res.Evidence = append(res.Evidence, "OIDC PKCE S256 not advertised")
					}
				}
				if iss, _ := doc["issuer"].(string); iss != "" && strings.TrimRight(iss, "/") != strings.TrimRight(opts.IssuerURL, "/") {
					res.Evidence = append(res.Evidence, "OIDC issuer mismatch")
				}
			}
		}
	}
	// Header-claim validation alone is not a live vulnerability.
	if res.Verdict == "inconclusive" {
		if len(res.Evidence) > 0 && (strings.Contains(strings.Join(res.Evidence, " "), "alg_none") || strings.Contains(strings.Join(res.Evidence, " "), "jku")) {
			res.Reason = "offline JWT header/claim findings only; live endpoint not confirmed vulnerable"
		} else {
			res.Verdict = "not_vulnerable"
			res.Reason = "no alg=none/empty-signature/expired-token acceptance or OAuth/OIDC redirect flaw observed"
		}
	}
	return res
}

func decodeJWTPart(part string) ([]byte, error) {
	raw := strings.TrimRight(part, "=")
	// raw URL base64
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	_ = alphabet
	return base64RawURLDecode(raw)
}

func encodeJWTPart(b []byte) string { return base64RawURLEncode(b) }
