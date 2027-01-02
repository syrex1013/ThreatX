package server

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/egress"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/proof"
	"github.com/syrex1013/ThreatX/traffic"
)

// deterministicVerifierClass maps a finding to verify_sqli / verify_graphql /
// verify_jwt_oidc, or "" when no deterministic verifier applies.
func deterministicVerifierClass(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	low := strings.ToLower(f.VulnClass + " " + f.Name + " " + f.Summary)
	switch {
	case strings.Contains(low, "sqli") || strings.Contains(low, "sql injection") || strings.Contains(low, "sql_injection") || strings.Contains(low, "sql-injection"):
		return "verify_sqli"
	case strings.Contains(low, "graphql"):
		return "verify_graphql"
	case strings.Contains(low, "jwt") || strings.Contains(low, "oauth") || strings.Contains(low, "oidc"):
		return "verify_jwt_oidc"
	}
	return ""
}

var verifyBearerRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
var verifyURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

func parseReqHead(head string) (method string, headers map[string]string) {
	headers = map[string]string{}
	head = strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(head, "\n")
	if len(lines) > 0 {
		if parts := strings.Fields(lines[0]); len(parts) > 0 {
			method = parts[0]
		}
	}
	for _, line := range lines[1:] {
		name, val, ok := strings.Cut(line, ":")
		if ok {
			headers[strings.TrimSpace(name)] = strings.TrimSpace(val)
		}
	}
	return method, headers
}

func (s *Server) deterministicBaseRequest(ctx context.Context, f *db.DBFinding) (proof.VerifyRequest, string, error) {
	base := proof.VerifyRequest{Method: "GET", Headers: map[string]string{}}
	trafficID := ""
	if tr, err := s.m.PG().GetFindingTraffic(ctx, f.ID); err == nil && tr != nil {
		var chosen *db.FindingTrafficBinding
		for i := range tr.Bindings {
			b := &tr.Bindings[i]
			if b.Role == "proof" || b.Role == "verification" || b.Role == "" {
				chosen = b
				break
			}
			if chosen == nil {
				chosen = b
			}
		}
		if chosen != nil {
			snap := chosen.Snapshot
			base.Method, base.URL = snap.Method, snap.URL
			trafficID = snap.SourceTrafficID
			m, h := parseReqHead(snap.ReqHead)
			if base.Method == "" {
				base.Method = m
			}
			base.Headers = h
			if s.m.traffic != nil && trafficID != "" {
				if reqText, _, err := s.m.traffic.Get(trafficID); err == nil {
					head, body, _ := strings.Cut(strings.ReplaceAll(reqText, "\r\n", "\n"), "\n\n")
					m2, h2 := parseReqHead(head)
					if base.Method == "" {
						base.Method = m2
					}
					for k, v := range h2 {
						if _, exists := base.Headers[k]; !exists {
							base.Headers[k] = v
						}
					}
					base.Body = body
				}
			}
		}
	}
	if strings.TrimSpace(base.URL) == "" {
		raw := f.Evidence + " " + f.Summary + " " + f.Name
		if m := verifyURLRe.FindString(raw); m != "" {
			base.URL = strings.TrimRight(m, ".,;:'\")")
		}
	}
	if strings.TrimSpace(base.Method) == "" {
		base.Method = "GET"
	}
	// Strip credentials from base headers; role handles supply them.
	for k := range base.Headers {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "authorization" || lk == "host" || lk == "content-length" || lk == "connection" {
			delete(base.Headers, k)
		}
	}
	if strings.TrimSpace(base.URL) == "" {
		return base, trafficID, fmt.Errorf("no bound request URL/traffic for finding %d", f.ID)
	}
	return base, trafficID, nil
}

func verifierTransition(verdict, currentStatus string, poe int) (write bool, status string, nextPOE int) {
	switch verdict {
	case "verified":
		if poe < verificationMinPOE {
			poe = verificationMinPOE
		}
		return true, db.VerificationVerified, poe
	case "not_vulnerable":
		return true, db.VerificationFalsePositive, poe
	default:
		return false, currentStatus, poe
	}
}

// runDeterministicVerifier executes the class-appropriate deterministic Go
// verifier against the finding's bound traffic, stores the trace, and applies a
// server-verified verdict. All replay traffic goes through traffic/replay.go,
// the target scope gate and host pacing.
func (s *Server) runDeterministicVerifier(ctx context.Context, findingID int64) (*proof.VerifierResult, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return nil, fmt.Errorf("finding %d not found", findingID)
	}
	class := deterministicVerifierClass(f)
	if class == "" {
		return nil, nil
	}
	if s.m.traffic == nil {
		return nil, fmt.Errorf("traffic replay store unavailable")
	}
	base, prevRef, err := s.deterministicBaseRequest(ctx, f)
	if err != nil {
		return nil, err
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
		if t, ok := s.m.Task(fmt.Sprint(taskID)); ok {
			ctx = intercept.WithTargetScope(ctx, t.targetScope(intercept.DefaultTargetWaitBound))
		}
	}
	replay := func(callCtx context.Context, req proof.VerifyRequest) (proof.VerifyResponse, error) {
		if res := intercept.GateRenderedURL(callCtx, "deterministic_verify", req.URL); res.Code != "" {
			return proof.VerifyResponse{}, fmt.Errorf("scope/target gate refused %s: %s", req.URL, res.Code)
		}
		if u, err := url.Parse(req.URL); err == nil && u.Hostname() != "" {
			_ = egress.Wait(callCtx, strings.ToLower(u.Hostname()))
		}
		var headers []traffic.ReplayHeader
		keys := make([]string, 0, len(req.Headers))
		for k := range req.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			headers = append(headers, traffic.ReplayHeader{Name: k, Value: req.Headers[k]})
		}
		rr := traffic.ReplayRequest{Method: req.Method, URL: req.URL, Headers: headers, Body: []byte(req.Body), TaskID: taskID}
		if req.Role != "" && !strings.EqualFold(req.Role, "unauth") {
			rr.Role = req.Role
		}
		out, err := s.m.traffic.Replay(callCtx, rr)
		if err != nil {
			return proof.VerifyResponse{Error: err.Error()}, err
		}
		hdr := map[string]string{}
		for _, h := range out.Headers {
			if _, ok := hdr[h.Name]; !ok {
				hdr[h.Name] = h.Value
			}
		}
		body := ""
		if i := strings.Index(out.Raw, "\n\n"); i >= 0 {
			body = out.Raw[i+2:]
		}
		ref := out.TrafficID
		if ref == "" && prevRef != "" && out.Recorded {
			ref = prevRef
		}
		return proof.VerifyResponse{Status: out.Status, Headers: hdr, Body: body, DurationMS: out.DurationMS, TrafficRef: ref}, nil
	}
	var result proof.VerifierResult
	switch class {
	case "verify_sqli":
		result = proof.VerifySQLi(ctx, replay, base)
	case "verify_graphql":
		roles := []string{"unauth"}
		if vault := s.m.SessionVault(); vault != nil && taskID > 0 {
			for _, r := range vault.Roles(taskID) {
				roles = append(roles, r)
			}
		}
		result = proof.VerifyGraphQL(ctx, replay, base, roles)
	case "verify_jwt_oidc":
		opts := proof.JWTOIDCOptions{TestExpired: true}
		if auth := base.Headers["Authorization"]; strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			opts.Token = strings.TrimSpace(auth[7:])
		}
		if opts.Token == "" {
			opts.Token = verifyBearerRe.FindString(f.Evidence + " " + f.Summary + " " + f.Name)
		}
		result = proof.VerifyJWTOIDC(ctx, replay, base, opts)
	}
	if err := s.m.pg.SetFindingVerifierTrace(findingID, result); err != nil {
		return &result, err
	}
	write, status, poe := verifierTransition(result.Verdict, f.VerificationStatus, f.PoELevel)
	if write {
		note := class + ": " + result.Reason
		if err := s.m.pg.SetFindingVerification(findingID, status, poe, note); err != nil {
			return &result, err
		}
	}
	return &result, nil
}

// autoDeterministicVerify runs the deterministic verifier in the verify lane
// (best-effort, bounded timeout).
func (s *Server) autoDeterministicVerify(findingID int64) {
	ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
	defer cancel()
	if _, err := s.runDeterministicVerifier(ctx, findingID); err != nil {
		// inconclusive/unmapped findings are normal; no noisy error.
		return
	}
}
