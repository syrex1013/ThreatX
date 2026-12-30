package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLLMErrorInfoForKinds(t *testing.T) {
	cases := []struct {
		name string
		err  error
		kind string
	}{
		{"openai quota", errors.New(`openai: status 429: {"error":{"message":"You exceeded your current quota","type":"insufficient_quota"}}`), LLMErrorQuotaExhausted},
		{"gemini quota failure", errors.New(`gemini: status 429: {"error":{"code":429,"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","retryDelay":"30s"}]}}`), LLMErrorQuotaExhausted},
		{"rate limit", errors.New(`anthropic: status 429: {"type":"error","error":{"type":"rate_limit_error","message":"Number of request tokens has exceeded your per-minute limit"}}`), LLMErrorRateLimited},
		{"auth", errors.New(`openai: status 401: {"error":{"message":"Incorrect API key provided","type":"invalid_request_error"}}`), LLMErrorAuth},
		{"bad request", errors.New(`anthropic: status 400: {"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long"}}`), LLMErrorBadRequest},
		{"timeout", errors.New(`openai: Post "https://api.example.com": context deadline exceeded`), LLMErrorTimeout},
		{"upstream 500", errors.New(`openai: status 500: {"error":{"message":"internal error"}}`), LLMErrorUpstream},
		{"402 billing", errors.New(`omniroute: status 402: {"error":"no active plan"}`), LLMErrorQuotaExhausted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := LLMErrorInfoFor(tc.err)
			if info == nil {
				t.Fatal("expected structured info")
			}
			if info.Kind != tc.kind {
				t.Fatalf("kind = %q, want %q (summary %q)", info.Kind, tc.kind, info.Summary)
			}
			if info.Summary == "" || info.Raw == "" {
				t.Fatal("summary and raw must be populated")
			}
		})
	}
}

func TestLLMErrorInfoForFields(t *testing.T) {
	err := WithLLMErrorContext(
		errors.New(`sideren: status 429: five_hour_limit_reached, retry_after: 18000`),
		LLMErrorContext{ProfileID: 7, ProfileName: "Sideren", Provider: "openai", Model: "gpt-5", FailoverTo: "Openscale"},
	)
	info := LLMErrorInfoFor(err)
	if info == nil {
		t.Fatal("expected structured info")
	}
	if info.Kind != LLMErrorQuotaExhausted {
		t.Fatalf("kind = %q", info.Kind)
	}
	if info.ProfileName != "Sideren" || info.Model != "gpt-5" || info.Provider != "openai" || info.ProfileID != 7 {
		t.Fatalf("context not merged: %+v", info)
	}
	if info.FailoverTo != "Openscale" {
		t.Fatalf("failover_to = %q", info.FailoverTo)
	}
	if info.RetryAfterS != 18000 {
		t.Fatalf("retry_after_s = %d", info.RetryAfterS)
	}
	if !strings.Contains(info.Summary, "Sideren") || !strings.Contains(info.Summary, "Openscale") {
		t.Fatalf("summary missing names: %q", info.Summary)
	}
}

func TestLLMErrorInfoForGeminiRetryDelay(t *testing.T) {
	err := errors.New(`status 429: {"error":{"code":429,"message":"Resource has been exhausted","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"45s"}]}}`)
	info := LLMErrorInfoFor(err)
	if info == nil {
		t.Fatal("expected structured info")
	}
	if info.Kind != LLMErrorQuotaExhausted {
		t.Fatalf("kind = %q, want quota_exhausted (retry_after>10 lockout)", info.Kind)
	}
	if info.RetryAfterS != 45 {
		t.Fatalf("retry_after_s = %d, want 45", info.RetryAfterS)
	}
}

func TestLLMErrorInfoForNestedContextIdentity(t *testing.T) {
	providerErr := errors.New(`gemini: status 429: {"error":{"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED"}}`)
	inner := WithLLMErrorContext(providerErr, LLMErrorContext{
		ProfileID: 12, ProfileName: "Openscale", Provider: "gemini", Model: "gemini-3.5-flash-lite",
	})
	err := WithLLMErrorContext(inner, LLMErrorContext{
		ProfileID: 7, ProfileName: "Sideren", Provider: "openai", Model: "gpt-5", FailoverTo: "Openscale",
	})
	info := LLMErrorInfoFor(err)
	if info == nil {
		t.Fatal("expected structured info")
	}
	if info.ProfileName != "Openscale" || info.Model != "gemini-3.5-flash-lite" || info.ProfileID != 12 {
		t.Fatalf("innermost identity: %+v", info)
	}
	if info.FailoverTo != "Openscale" {
		t.Fatalf("failover_to = %q, want outer hint", info.FailoverTo)
	}
	if !strings.Contains(info.Summary, "Openscale") {
		t.Fatalf("summary should name failed profile: %q", info.Summary)
	}
	if strings.Contains(info.Summary, "Sideren") {
		t.Fatalf("summary must not use outer primary label: %q", info.Summary)
	}
}

func TestLLMErrorInfoForPartialContextNoHybrid(t *testing.T) {
	err := WithLLMErrorContext(
		errors.New(`gemini: status 429: quota`),
		LLMErrorContext{Model: "gemini-3.5-flash-lite", Provider: "gemini"},
	)
	info := LLMErrorInfoFor(err)
	if info == nil {
		t.Fatal("expected structured info")
	}
	if info.ProfileName != "" || info.ProfileID != 0 {
		t.Fatalf("partial model context must not invent profile name: %+v", info)
	}
	if info.Model != "gemini-3.5-flash-lite" {
		t.Fatalf("model = %q", info.Model)
	}
}

func TestLLMErrorInfoForUnknownContextNoIdentity(t *testing.T) {
	info := LLMErrorInfoFor(errors.New(`openai: status 429: rate limit`))
	if info == nil {
		t.Fatal("expected structured info")
	}
	if info.ProfileName != "" || info.ProfileID != 0 || info.Model != "" {
		t.Fatalf("provider-only error should not invent profile identity: %+v", info)
	}
}

func TestLLMErrorInfoForIgnoresNonLLM(t *testing.T) {
	for _, err := range []error{
		nil,
		errors.New("polling loop detected: repeated identical read-only polls"),
		errors.New("value sweep loop detected: stop brute-forcing"),
		fmt.Errorf("wrap: %w", errors.New("disk full")),
	} {
		if info := LLMErrorInfoFor(err); info != nil {
			t.Fatalf("expected nil info for %v, got %+v", err, info)
		}
	}
}
