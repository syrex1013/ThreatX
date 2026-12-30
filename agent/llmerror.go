package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// LLMErrorInfo is the structured payload attached to an activity's metadata
// (metadata.llm_error) when an agent run ends on a provider/LLM failure, so the
// UI can render a calm status card instead of the raw provider error blob.
type LLMErrorInfo struct {
	Kind           string `json:"kind"` // quota_exhausted | rate_limited | auth_error | timeout | bad_request | upstream_error
	Provider       string `json:"provider,omitempty"`
	Model          string `json:"model,omitempty"`
	ProfileID      int64  `json:"profile_id,omitempty"`
	ProfileName    string `json:"profile_name,omitempty"`
	Summary        string `json:"summary"`
	ResetAt        string `json:"reset_at,omitempty"`
	RetryAfterS    int    `json:"retry_after_s,omitempty"`
	FailoverTo     string `json:"failover_to,omitempty"`
	ChainExhausted bool   `json:"chain_exhausted,omitempty"`
	Raw            string `json:"raw"`
}

// LLMErrorContext carries the routing identity of the profile that produced an
// LLM error (which profile/model/provider, and which profile the pool failed
// over to). task_llm wraps provider errors with it; the classifier merges it
// into LLMErrorInfo so the UI can name names without re-deriving them.
type LLMErrorContext struct {
	ProfileID      int64  `json:"profile_id,omitempty"`
	ProfileName    string `json:"profile_name,omitempty"`
	Provider       string `json:"provider,omitempty"`
	Model          string `json:"model,omitempty"`
	FailoverTo     string `json:"failover_to,omitempty"`
	ChainExhausted bool   `json:"chain_exhausted,omitempty"`
}

type llmErrorWrap struct {
	err error
	ctx LLMErrorContext
}

func (e *llmErrorWrap) Error() string { return e.err.Error() }
func (e *llmErrorWrap) Unwrap() error { return e.err }

// WithLLMErrorContext tags err with the LLM routing context of the call that
// produced it. The wrap preserves the error text and unwrap chain, so every
// existing errors.Is/As check keeps working.
func WithLLMErrorContext(err error, ctx LLMErrorContext) error {
	if err == nil {
		return nil
	}
	return &llmErrorWrap{err: err, ctx: ctx}
}

// llmErrorContextOf returns the routing context for the profile that actually
// failed. Nested wraps contribute the innermost identity-bearing layer; failover
// hints merge on the walk outward→inward (inner overwrites hint fields).
func llmErrorContextOf(err error) (LLMErrorContext, bool) {
	var merged LLMErrorContext
	found := false
	for {
		var w *llmErrorWrap
		if !errors.As(err, &w) {
			break
		}
		found = true
		c := w.ctx
		if c.ProfileID > 0 || c.ProfileName != "" || c.Model != "" || c.Provider != "" {
			merged.ProfileID = c.ProfileID
			merged.ProfileName = c.ProfileName
			merged.Provider = c.Provider
			merged.Model = c.Model
		}
		if c.FailoverTo != "" {
			merged.FailoverTo = c.FailoverTo
		}
		merged.ChainExhausted = merged.ChainExhausted || c.ChainExhausted
		err = w.err
	}
	return merged, found
}

// llmErrorKinds are the stable kind values emitted in LLMErrorInfo.Kind.
const (
	LLMErrorQuotaExhausted = "quota_exhausted"
	LLMErrorRateLimited    = "rate_limited"
	LLMErrorAuth           = "auth_error"
	LLMErrorTimeout        = "timeout"
	LLMErrorBadRequest     = "bad_request"
	LLMErrorUpstream       = "upstream_error"
)

// llmBillingMarkers are account/billing exhaustion phrases seen in production
// gateway and provider error bodies. They deliberately mirror the markers
// isQuotaError matches in server/task_llm.go so classification and failover
// agree on what "quota" means.
var llmBillingMarkers = []string{
	"insufficient_balance", "insufficient balance",
	"all_targets_skipped", "all targets skipped",
	"five_hour_limit_reached", "five hour limit reached", "5-hour window",
	"weekly allowance",
	"no active plan",
	"status 402", "payment required", "payment method",
	"account overdrawn", "credit limit", "plan credits", "spend limit",
	"insufficient_quota", "billing_hard_limit_reached", "billing_not_active",
}

var llmAuthMarkers = []string{
	"status 401", "status 403", "http 401", "http 403",
	"unauthorized", "authentication", "invalid api key", "invalid_api_key",
	"invalid x-api-key", "permission denied", "permission_error",
	"authentication_error", "forbidden", "access denied",
}

var llmBadRequestMarkers = []string{
	"status 400", "status 404", "status 413", "status 422",
	"bad request", "invalid_request", "invalid request",
	"context length", "context_length", "maximum context", "too long",
	"prompt is too long", "unsupported parameter", "unsupported_parameter",
}

var llmRateLimitMarkers = []string{
	"status 429", "http 429", "rate limit", "rate_limit", "ratelimit",
	"too many requests", "resource_exhausted", "resource exhausted",
	"quota metric", "requests per minute", "tokens per minute",
}

var llmTimeoutMarkers = []string{
	"timeout", "timed out", "deadline exceeded", "context deadline",
	"i/o timeout", "idle timeout", "status 408", "request timeout",
}

var llmStatusRe = regexp.MustCompile(`(?i)(?:status|http|code)["'\s:=]+(\d{3})\b`)
var llmRetryAfterRe = regexp.MustCompile(`(?i)retry[_\-\s]?after["'\s:=]+([0-9]+(?:\.[0-9]+)?)`)
var llmRetryDelayRe = regexp.MustCompile(`(?i)retry[_\-\s]?delay["'\s:=]+"?([0-9]+(?:\.[0-9]+)?)s`)

func llmHasMarker(s string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// llmStatusCode extracts the first HTTP-ish status code mentioned in an error
// string ("status 429", `"code": 429`, "HTTP 401"), 0 when absent.
func llmStatusCode(s string) int {
	m := llmStatusRe.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	if n, err := strconv.Atoi(m[1]); err == nil {
		return n
	}
	return 0
}

// classifyLLMErrorKind buckets a raw provider error string. Billing/quota
// exhaustion is checked first (it is never transient jitter), then deterministic
// 4xx classes, rate limiting, timeouts, and finally a generic upstream error.
func classifyLLMErrorKind(raw string) string {
	s := strings.ToLower(raw)
	if IsQuotaExhaustedMessage(raw) || llmHasMarker(s, llmBillingMarkers) {
		return LLMErrorQuotaExhausted
	}
	if code := llmStatusCode(s); code == 401 || code == 403 || llmHasMarker(s, llmAuthMarkers) {
		return LLMErrorAuth
	}
	if code := llmStatusCode(s); code == 400 || code == 404 || code == 413 || code == 422 || llmHasMarker(s, llmBadRequestMarkers) {
		return LLMErrorBadRequest
	}
	if llmStatusCode(s) == 429 || llmHasMarker(s, llmRateLimitMarkers) {
		return LLMErrorRateLimited
	}
	if llmStatusCode(s) == 408 || llmHasMarker(s, llmTimeoutMarkers) {
		return LLMErrorTimeout
	}
	return LLMErrorUpstream
}

// llmErrorLooksProviderish reports whether an error string plausibly came from
// an LLM provider call rather than application logic (poll-loop guards, tool
// failures, cancellations). Used to decide whether an unwrapped error deserves
// a structured card at all.
func llmErrorLooksProviderish(s string) bool {
	ls := strings.ToLower(s)
	for _, marker := range []string{
		"status ", "http ", "openai", "anthropic", "claude", "gemini", "ollama",
		"omniroute", "bedrock", "quota", "rate limit", "rate_limit", "too many requests",
		"timeout", "timed out", "deadline", "overloaded", "insufficient",
		"payment", "credit", "balance", "unauthorized", "forbidden", "authentication",
		"bad request", "context length", "empty response", "decode response",
		"model_error", "llm", "provider",
	} {
		if strings.Contains(ls, marker) {
			return true
		}
	}
	return false
}

// providerErrorFields are the details recovered from a provider's JSON error
// body (OpenAI {"error":{message,type,code}}, Anthropic {"type":"error",...},
// Google {"error":{...,details:[QuotaFailure, retryDelay]}}).
type providerErrorFields struct {
	message      string
	retryAfterS  int
	resetAt      string
	quotaFailure bool
}

// extractProviderErrorFields pulls message/retry/reset hints out of the first
// JSON document embedded in an error string. Returns zero fields when the error
// carries no parseable JSON body.
func extractProviderErrorFields(raw string) providerErrorFields {
	var out providerErrorFields
	start := strings.IndexByte(raw, '{')
	end := strings.LastIndexByte(raw, '}')
	if start < 0 || end <= start {
		return out
	}
	var doc any
	if err := json.Unmarshal([]byte(raw[start:end+1]), &doc); err != nil {
		return out
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 6 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				lk := strings.ToLower(k)
				switch {
				case lk == "message" && out.message == "":
					if s, ok := val.(string); ok {
						out.message = strings.TrimSpace(s)
					}
				case lk == "@type":
					if s, ok := val.(string); ok && strings.Contains(s, "QuotaFailure") {
						out.quotaFailure = true
					}
				case strings.Contains(lk, "retry") && (strings.Contains(lk, "after") || lk == "retrydelay" || strings.Contains(lk, "delay")):
					if out.retryAfterS == 0 {
						out.retryAfterS = llmJSONSeconds(val)
					}
				case strings.Contains(lk, "reset"):
					if out.resetAt == "" {
						out.resetAt = llmJSONResetAt(val)
					}
				}
				walk(val, depth+1)
			}
		case []any:
			for _, item := range t {
				walk(item, depth+1)
			}
		}
	}
	walk(doc, 0)
	return out
}

// llmJSONSeconds interprets a JSON value as a delay in seconds: a number, or a
// protobuf-style duration string like "30s" / "1.5s".
func llmJSONSeconds(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t + 0.5)
	case string:
		t = strings.TrimSpace(strings.Trim(t, `"`))
		if d, err := time.ParseDuration(t); err == nil {
			return int(d.Seconds() + 0.5)
		}
		if n, err := strconv.ParseFloat(t, 64); err == nil {
			return int(n + 0.5)
		}
	}
	return 0
}

// llmJSONResetAt renders a JSON reset timestamp as RFC3339 when it is an epoch
// (seconds or milliseconds) and keeps the raw string otherwise.
func llmJSONResetAt(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		sec := int64(t)
		if sec > 1e12 { // milliseconds
			sec /= 1000
		}
		if sec > 0 {
			return time.Unix(sec, 0).UTC().Format(time.RFC3339)
		}
	}
	return ""
}

// llmRetryAfterSeconds recovers a retry delay (seconds) from non-JSON error
// text: "retry_after: 60", "retry-after=120", `"retryDelay":"30s"`.
func llmRetryAfterSeconds(raw string) int {
	if m := llmRetryAfterRe.FindStringSubmatch(raw); m != nil {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil {
			return int(f + 0.5)
		}
	}
	if m := llmRetryDelayRe.FindStringSubmatch(raw); m != nil {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil {
			return int(f + 0.5)
		}
	}
	return 0
}

func llmDetectProvider(raw string, ctx LLMErrorContext) string {
	if ctx.Provider != "" {
		return ctx.Provider
	}
	ls := strings.ToLower(raw)
	switch {
	case strings.Contains(ls, "openai-responses"):
		return "openai-responses"
	case strings.Contains(ls, "openai"), strings.Contains(ls, "gpt-"):
		return "openai"
	case strings.Contains(ls, "anthropic"), strings.Contains(ls, "claude"):
		return "anthropic"
	case strings.Contains(ls, "gemini"), strings.Contains(ls, "google.rpc"), strings.Contains(ls, "generativelanguage"):
		return "gemini"
	case strings.Contains(ls, "ollama"):
		return "ollama"
	case strings.Contains(ls, "omniroute"):
		return "omniroute"
	case strings.Contains(ls, "bedrock"):
		return "bedrock-gateway"
	}
	return ""
}

// llmQuotaPhrase picks the plain-English quota description for the summary.
func llmQuotaPhrase(raw string) string {
	ls := strings.ToLower(raw)
	switch {
	case strings.Contains(ls, "five_hour") || strings.Contains(ls, "five hour") || strings.Contains(ls, "5-hour"):
		return "5-hour quota reached"
	case strings.Contains(ls, "weekly"):
		return "weekly quota reached"
	case strings.Contains(ls, "insufficient") || strings.Contains(ls, "balance") ||
		strings.Contains(ls, "credit") || strings.Contains(ls, "402") ||
		strings.Contains(ls, "payment") || strings.Contains(ls, "billing") ||
		strings.Contains(ls, "no active plan") || strings.Contains(ls, "overdrawn"):
		return "billing/quota exhausted"
	default:
		return "quota exhausted"
	}
}

var llmKindPhrases = map[string]string{
	LLMErrorRateLimited: "rate limited",
	LLMErrorAuth:        "authentication failed",
	LLMErrorTimeout:     "timed out",
	LLMErrorBadRequest:  "request rejected",
	LLMErrorUpstream:    "provider error",
}

func llmTruncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return strings.TrimSpace(s[:max]) + "…"
}

// LLMErrorInfoFor classifies err into a structured LLMErrorInfo. It returns nil
// for nil errors and for errors that do not look like provider/LLM failures
// (tool errors, poll-loop guards, plain application errors), so callers can
// attach the payload unconditionally. Routing context wrapped via
// WithLLMErrorContext always yields an info (kind defaults to upstream_error).
func LLMErrorInfoFor(err error) *LLMErrorInfo {
	if err == nil {
		return nil
	}
	raw := err.Error()
	ctx, hasCtx := llmErrorContextOf(err)
	fields := extractProviderErrorFields(raw)
	kind := classifyLLMErrorKind(raw)
	if fields.quotaFailure {
		kind = LLMErrorQuotaExhausted
	}
	if !hasCtx && !llmErrorLooksProviderish(raw) {
		return nil
	}
	// A retry_after longer than the same-provider retry budget is a lockout,
	// not jitter: surface it as quota exhaustion even when markers missed.
	if kind == LLMErrorRateLimited {
		ra := fields.retryAfterS
		if ra == 0 {
			ra = llmRetryAfterSeconds(raw)
		}
		if ra > 10 {
			kind = LLMErrorQuotaExhausted
		}
	}
	retryAfter := fields.retryAfterS
	if retryAfter == 0 {
		retryAfter = llmRetryAfterSeconds(raw)
	}
	info := &LLMErrorInfo{
		Kind:           kind,
		Provider:       llmDetectProvider(raw, ctx),
		Model:          ctx.Model,
		ProfileID:      ctx.ProfileID,
		ProfileName:    ctx.ProfileName,
		ResetAt:        fields.resetAt,
		RetryAfterS:    retryAfter,
		FailoverTo:     ctx.FailoverTo,
		ChainExhausted: ctx.ChainExhausted,
		Raw:            llmTruncate(raw, 4096),
	}
	phrase := llmKindPhrases[kind]
	if kind == LLMErrorQuotaExhausted {
		phrase = llmQuotaPhrase(raw)
	}
	subject := ctx.ProfileName
	if subject == "" && ctx.ProfileID > 0 {
		subject = fmt.Sprintf("profile #%d", ctx.ProfileID)
	}
	if subject == "" {
		subject = info.Provider
	}
	if subject == "" {
		subject = "LLM provider"
	}
	summary := subject + " " + phrase
	if info.FailoverTo != "" {
		summary += " — failing over to " + info.FailoverTo
	} else if info.ChainExhausted {
		summary += " — no fallback profiles left"
	}
	if fields.message != "" {
		summary += ": " + llmTruncate(fields.message, 100)
	}
	info.Summary = llmTruncate(summary, 240)
	return info
}
