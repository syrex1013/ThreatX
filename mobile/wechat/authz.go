package wechat

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ErrApprovalRequired is returned when an A/B authorization plan or run is
// requested without explicit target approval.
var ErrApprovalRequired = errors.New("wechat: explicit target approval is required for A/B authorization tests")

// ABTestPlanOptions configures the A/B authorization test planner. Approved
// must be true and ApprovedTargets must name the approved hosts/CIDRs.
type ABTestPlanOptions struct {
	Endpoints       []Endpoint
	Approved        bool
	ApprovedTargets []string
	IdentityA       string
	IdentityB       string
	Method          string
	HeaderNamesA    []string
	HeaderNamesB    []string
	MaxCases        int
}

// ABTestCase is one planned pair of requests: subject A (owner) and subject B
// (other identity or anonymous) against the same endpoint.
type ABTestCase struct {
	Name         string   `json:"name"`
	Endpoint     string   `json:"endpoint"`
	Method       string   `json:"method"`
	Safe         bool     `json:"safe"`
	SubjectA     string   `json:"subject_a"`
	SubjectB     string   `json:"subject_b"`
	HeaderNamesA []string `json:"header_names_a,omitempty"`
	HeaderNamesB []string `json:"header_names_b,omitempty"`
	Expectation  string   `json:"expectation"`
}

// ABTestPlan is the output of the planner. It sends no traffic.
type ABTestPlan struct {
	Approved        bool         `json:"approved"`
	ApprovedTargets []string     `json:"approved_targets"`
	IdentityA       string       `json:"identity_a"`
	IdentityB       string       `json:"identity_b"`
	Cases           []ABTestCase `json:"cases"`
	Rejected        []string     `json:"rejected,omitempty"`
	Notes           []string     `json:"notes,omitempty"`
}

func normalizeHostTarget(raw string) (host string, cidr *net.IPNet, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, false
	}
	if _, n, err := net.ParseCIDR(raw); err == nil {
		return "", n, true
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			raw = u.Hostname()
		}
	} else if strings.Contains(raw, "/") {
		if u, err := url.Parse("//" + raw); err == nil && u.Hostname() != "" {
			raw = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	raw = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if raw == "" {
		return "", nil, false
	}
	return raw, nil, true
}

func hostApproved(host string, targets []string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	for _, raw := range targets {
		t, cidr, ok := normalizeHostTarget(raw)
		if !ok {
			continue
		}
		if cidr != nil {
			if ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		switch {
		case strings.HasPrefix(t, "*."):
			suffix := t[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		case strings.HasPrefix(t, "."):
			if strings.HasSuffix(host, t) && len(host) > len(t) {
				return true
			}
		case host == t:
			return true
		}
	}
	return false
}

func cleanHeaderNames(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, h := range in {
		h = strings.TrimSpace(h)
		if h == "" || len(h) > 128 {
			continue
		}
		valid := true
		for _, r := range h {
			if r < 0x20 || r == 0x7f || r == ':' {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		k := strings.ToLower(h)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// PlanABTests builds A/B authorization test cases for the supplied endpoints.
// It fails closed when Approve is false or no approved target is supplied, and
// rejects endpoints whose host is not covered by an approved target.
func PlanABTests(opts ABTestPlanOptions) (*ABTestPlan, error) {
	if !opts.Approved {
		return nil, ErrApprovalRequired
	}
	targets := make([]string, 0, len(opts.ApprovedTargets))
	for _, t := range opts.ApprovedTargets {
		if strings.TrimSpace(t) != "" {
			targets = append(targets, strings.TrimSpace(t))
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: approved_targets is empty", ErrApprovalRequired)
	}
	if len(opts.Endpoints) == 0 {
		return nil, errors.New("wechat: at least one endpoint is required for an A/B test plan")
	}
	identityA := strings.TrimSpace(opts.IdentityA)
	if identityA == "" {
		identityA = "authenticated subject A"
	}
	identityB := strings.TrimSpace(opts.IdentityB)
	if identityB == "" {
		identityB = "second identity or anonymous subject B"
	}
	maxCases := opts.MaxCases
	if maxCases <= 0 {
		maxCases = 50
	}
	if maxCases > 100 {
		maxCases = 100
	}
	plan := &ABTestPlan{
		Approved: true, ApprovedTargets: targets, IdentityA: identityA, IdentityB: identityB,
		Cases: []ABTestCase{},
		Notes: []string{
			"Plan only: no request has been sent. A/B results are signals to verify, not proof of an authorization flaw.",
			"Use only operator-approved test accounts and resources; do not access third-party user data.",
		},
	}
	hA := cleanHeaderNames(opts.HeaderNamesA)
	hB := cleanHeaderNames(opts.HeaderNamesB)
	seen := map[string]bool{}
	for _, ep := range opts.Endpoints {
		raw := strings.TrimSpace(ep.URL)
		if raw == "" && strings.HasPrefix(strings.TrimSpace(ep.Path), "/") {
			plan.Rejected = append(plan.Rejected, "relative path without host: "+ep.Path)
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			plan.Rejected = append(plan.Rejected, "invalid endpoint URL: "+raw)
			continue
		}
		host := strings.ToLower(u.Hostname())
		if !hostApproved(host, targets) {
			plan.Rejected = append(plan.Rejected, "target not in approved_targets: "+host)
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(ep.Method))
		if method == "" {
			method = strings.ToUpper(strings.TrimSpace(opts.Method))
		}
		if method == "" {
			method = http.MethodGet
		}
		if !validMethod(method) {
			plan.Rejected = append(plan.Rejected, "invalid method for "+raw+": "+method)
			continue
		}
		key := method + " " + raw
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(plan.Cases) >= maxCases {
			plan.Notes = append(plan.Notes, fmt.Sprintf("plan truncated at %d cases", maxCases))
			break
		}
		safe := method == http.MethodGet || method == http.MethodHead
		expectation := "B must not receive A's resource or data; expect 401/403/404 or a response without A's ownership markers. Compare status, length and body hash; do not treat similarity alone as proof."
		if !safe {
			expectation += " Non-idempotent method: run against a dedicated test resource and confirm approval first."
		}
		plan.Cases = append(plan.Cases, ABTestCase{
			Name: fmt.Sprintf("ab-%d-%s", len(plan.Cases)+1, method), Endpoint: raw, Method: method, Safe: safe,
			SubjectA: identityA, SubjectB: identityB, HeaderNamesA: hA, HeaderNamesB: hB,
			Expectation: expectation,
		})
	}
	if len(plan.Cases) == 0 {
		return nil, errors.New("wechat: no endpoint passed target approval")
	}
	return plan, nil
}

func validMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	}
	return false
}

// ABRunSubject carries the identity headers sent for one side of a case.
type ABRunSubject struct {
	Label   string            `json:"label"`
	Headers map[string]string `json:"headers,omitempty"`
}

// ABResponse is one bounded response observation; the body is never returned.
type ABResponse struct {
	Status    int    `json:"status"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
}

// ABCaseResult is one case's A and B observations.
type ABCaseResult struct {
	Name     string     `json:"name"`
	Endpoint string     `json:"endpoint"`
	Method   string     `json:"method"`
	A        ABResponse `json:"a"`
	B        ABResponse `json:"b"`
}

// ABRunResult aggregates all case observations.
type ABRunResult struct {
	Cases []ABCaseResult `json:"cases"`
	Sent  int            `json:"sent"`
	Notes []string       `json:"notes,omitempty"`
}

func validateHeaders(h map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range h {
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, "\r\n:") {
			return nil, errors.New("wechat: invalid request header name")
		}
		if strings.ContainsAny(v, "\r\n") {
			return nil, errors.New("wechat: invalid request header value")
		}
		if len(k) > 128 || len(v) > 4096 {
			return nil, errors.New("wechat: request header is too long")
		}
		out[k] = v
	}
	return out, nil
}

func doABRequest(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, maxBody int64) ABResponse {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return ABResponse{Error: "request: " + err.Error()}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ABResponse{Error: err.Error()}
	}
	defer resp.Body.Close()
	out := ABResponse{Status: resp.StatusCode}
	if maxBody <= 0 {
		maxBody = 256 << 10
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil && len(data) == 0 {
		out.Error = "read body: " + err.Error()
	}
	if int64(len(data)) > maxBody {
		data = data[:maxBody]
		out.Truncated = true
	}
	out.Bytes = int64(len(data))
	sum := sha256.Sum256(data)
	out.SHA256 = hex.EncodeToString(sum[:])
	return out
}

// RunABPlan executes a plan's safe (GET/HEAD) cases through the supplied
// client. In agent tools that client is the scope/target-gated probe client.
// Mutating methods and unapproved plans are refused.
func RunABPlan(ctx context.Context, client *http.Client, plan *ABTestPlan, a, b ABRunSubject) (*ABRunResult, error) {
	if plan == nil {
		return nil, errors.New("wechat: plan is required")
	}
	if !plan.Approved {
		return nil, ErrApprovalRequired
	}
	if client == nil {
		return nil, errors.New("wechat: HTTP client is required")
	}
	ha, err := validateHeaders(a.Headers)
	if err != nil {
		return nil, err
	}
	hb, err := validateHeaders(b.Headers)
	if err != nil {
		return nil, err
	}
	res := &ABRunResult{Cases: []ABCaseResult{}}
	for _, c := range plan.Cases {
		if !c.Safe {
			res.Notes = append(res.Notes, "skipped non-safe method: "+c.Method+" "+c.Endpoint)
			continue
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		ra := doABRequest(tctx, client, c.Method, c.Endpoint, ha, 0)
		cancel()
		tctx, cancel = context.WithTimeout(ctx, 20*time.Second)
		rb := doABRequest(tctx, client, c.Method, c.Endpoint, hb, 0)
		cancel()
		res.Cases = append(res.Cases, ABCaseResult{Name: c.Name, Endpoint: c.Endpoint, Method: c.Method, A: ra, B: rb})
		res.Sent += 2
	}
	res.Notes = append(res.Notes, "Status/hash differences are observations to verify against the application's authorization model, not proof.")
	return res, nil
}
