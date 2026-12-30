package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/syrex1013/ThreatX/chains"
	"github.com/syrex1013/ThreatX/cloudpivot"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/evidence"
	identityaudit "github.com/syrex1013/ThreatX/identity"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/report"
	"github.com/syrex1013/ThreatX/swarm"
	"github.com/syrex1013/ThreatX/traffic"
	"github.com/syrex1013/ThreatX/web3inv"
)

func (s *Server) registerAdvancedOffensive(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/advanced/chains", s.advancedChains)
	mux.HandleFunc("GET /api/tasks/{id}/advanced/surface-schema", s.advancedSurfaceSchema)
	mux.HandleFunc("POST /api/tasks/{id}/advanced/probe", s.advancedProbe)
	mux.HandleFunc("GET /api/exploration/findings/{id}/evidence-bundle", s.findingEvidenceBundle)
	mux.HandleFunc("GET /api/exploration/findings/{id}/report-assistant", s.findingReportAssistant)
	mux.HandleFunc("GET /api/swarm/status", s.swarmStatus)
	mux.HandleFunc("POST /api/swarm/nodes", s.swarmRegisterNode)
	mux.HandleFunc("POST /api/swarm/heartbeat", s.swarmHeartbeat)
	mux.HandleFunc("POST /api/swarm/assign", s.swarmAssign)
	mux.HandleFunc("POST /api/swarm/complete", s.swarmComplete)
	mux.HandleFunc("POST /api/swarm/schedules", s.swarmAddSchedule)
	mux.HandleFunc("DELETE /api/swarm/schedules/{id}", s.swarmDeleteSchedule)
	mux.HandleFunc("POST /api/swarm/webhook", s.swarmWebhook)
}

func (s *Server) advancedChains(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	fs, err := s.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: strconv.FormatInt(id, 10), Sort: "severity"}, 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	in := make([]chains.Finding, 0, len(fs))
	for _, f := range fs {
		in = append(in, chains.Finding{
			ID: fmt.Sprintf("%d", f.ID), Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity,
			Summary: f.Summary, Evidence: f.Evidence, Status: f.Status,
		})
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "findings": len(in), "chains": chains.Synthesize(in)})
}

func (s *Server) advancedSurfaceSchema(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.offensiveTaskID(w, r); !ok {
		return
	}
	if s.m.traffic == nil {
		writeJSON(w, 200, map[string]any{"schema": traffic.InferOpenAPI(nil), "records_used": 0, "note": "traffic store unavailable"})
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	metas, err := s.m.traffic.Search(host, 0, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	records := make([]traffic.SchemaRecord, 0, len(metas))
	for _, m := range metas {
		rec := traffic.SchemaRecord{
			Method: m.Method, URL: m.URL, ResponseStatus: m.Status,
			ResponseHeaders: map[string][]string{},
		}
		if m.ContentType != "" {
			rec.ResponseHeaders["Content-Type"] = []string{m.ContentType}
		}
		// Best effort: pull bodies for up to 80 newest exchanges so JSON
		// request/response body schemas can be inferred too.
		if len(records) < 80 {
			if reqRaw, respRaw, gerr := s.m.traffic.Get(m.ID); gerr == nil {
				if req, rerr := http.ReadRequest(bufio.NewReader(strings.NewReader(reqRaw))); rerr == nil {
					rec.RequestHeaders = schemaHeaderMap(req.Header)
					if b, _ := io.ReadAll(io.LimitReader(req.Body, 256<<10)); len(b) > 0 {
						rec.RequestBody = string(b)
					}
				}
				if resp, rerr := http.ReadResponse(bufio.NewReader(strings.NewReader(respRaw)), nil); rerr == nil {
					rec.ResponseHeaders = schemaHeaderMap(resp.Header)
					if b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10)); len(b) > 0 {
						rec.ResponseBody = string(b)
					}
				}
			}
		}
		records = append(records, rec)
	}
	writeJSON(w, 200, map[string]any{"schema": traffic.InferOpenAPI(records), "records_used": len(records), "host": host})
}

func schemaHeaderMap(h http.Header) map[string][]string {
	out := map[string][]string{}
	for k, vs := range h {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

func (s *Server) advancedProbe(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.offensiveTaskID(w, r); !ok {
		return
	}
	var req struct {
		Kind    string            `json:"kind"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Options json.RawMessage   `json:"options"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	client := &http.Client{Timeout: 30 * time.Second}
	ctx := r.Context()
	switch kind {
	case "graphql":
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		var o struct {
			Execute bool `json:"execute"`
		}
		_ = json.Unmarshal(req.Options, &o)
		writeJSON(w, 200, probe.GraphQLProbe(ctx, client, req.URL, req.Headers, o.Execute))
	case "ws":
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		var o struct {
			Messages []string `json:"messages"`
			WaitMS   int      `json:"wait_ms"`
		}
		_ = json.Unmarshal(req.Options, &o)
		writeJSON(w, 200, probe.WebSocketProbe(ctx, nil, req.URL, req.Headers, o.Messages, time.Duration(o.WaitMS)*time.Millisecond))
	case "http2":
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		writeJSON(w, 200, probe.HTTP2Probe(ctx, client, nil, req.URL))
	case "grpc_web":
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		writeJSON(w, 200, probe.GrpcWebProbe(ctx, client, req.URL, req.Headers))
	case "ai_chat", "ai_redteam":
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		var o struct {
			Method       string   `json:"method"`
			Model        string   `json:"model"`
			BodyTemplate string   `json:"body_template"`
			Categories   []string `json:"categories"`
		}
		_ = json.Unmarshal(req.Options, &o)
		writeJSON(w, 200, probe.RedTeamChat(ctx, client, probe.RedTeamTarget{URL: req.URL, Headers: req.Headers, Method: o.Method, Model: o.Model, BodyTemplate: o.BodyTemplate, Categories: o.Categories}))
	case "ai_mcp", "mcp_scan":
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		writeJSON(w, 200, probe.MCPProbe(ctx, client, req.URL, req.Headers))
	case "cloud_metadata":
		var o struct {
			Provider string `json:"provider"`
		}
		_ = json.Unmarshal(req.Options, &o)
		writeJSON(w, 200, cloudpivot.ProbeMetadata(ctx, client, req.URL, o.Provider))
	case "cloud_s3", "cloud_iam":
		var o struct {
			AccessKey    string `json:"access_key"`
			SecretKey    string `json:"secret_key"`
			SessionToken string `json:"session_token"`
			Region       string `json:"region"`
		}
		_ = json.Unmarshal(req.Options, &o)
		if req.URL == "" || o.AccessKey == "" {
			writeErr(w, 400, "url, access_key and secret_key required in options")
			return
		}
		creds := &cloudpivot.Credentials{Provider: "aws", AccessKeyID: o.AccessKey, SecretAccessKey: o.SecretKey, SessionToken: o.SessionToken}
		if kind == "cloud_s3" {
			writeJSON(w, 200, cloudpivot.ListS3Buckets(ctx, client, req.URL, creds, o.Region))
		} else {
			writeJSON(w, 200, cloudpivot.ListIAMUsers(ctx, client, req.URL, creds, o.Region))
		}
	case "k8s":
		var o struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(req.Options, &o)
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		writeJSON(w, 200, cloudpivot.ProbeKubernetes(ctx, client, req.URL, o.Token, req.Headers))
	case "identity_jwt":
		var o struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(req.Options, &o)
		writeJSON(w, 200, identityaudit.InspectJWT(o.Token))
	case "identity_jwt_accept":
		var o struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(req.Options, &o)
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		writeJSON(w, 200, identityaudit.ProbeJWTAcceptance(ctx, client, req.URL, o.Token, req.Headers))
	case "identity_oauth":
		var o struct {
			ClientID     string   `json:"client_id"`
			RedirectURIs []string `json:"redirect_uris"`
			Scope        string   `json:"scope"`
		}
		_ = json.Unmarshal(req.Options, &o)
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		writeJSON(w, 200, identityaudit.ProbeOAuthRedirect(ctx, client, req.URL, o.ClientID, o.RedirectURIs, o.Scope))
	case "identity_oidc":
		if req.URL == "" {
			writeErr(w, 400, "url required")
			return
		}
		writeJSON(w, 200, identityaudit.ProbeOIDC(ctx, client, req.URL))
	case "saml":
		var o struct {
			XML string `json:"xml"`
		}
		_ = json.Unmarshal(req.Options, &o)
		writeJSON(w, 200, identityaudit.AuditSAMLMetadata([]byte(o.XML)))
	case "web3_storage":
		var o struct {
			Address string            `json:"address"`
			BlockA  string            `json:"block_a"`
			BlockB  string            `json:"block_b"`
			Slots   map[string]string `json:"slots"`
		}
		_ = json.Unmarshal(req.Options, &o)
		if req.URL == "" || o.Address == "" {
			writeErr(w, 400, "url (RPC) and options.address required")
			return
		}
		writeJSON(w, 200, web3inv.StorageDiff(ctx, client, req.URL, o.Address, o.BlockA, o.BlockB, o.Slots))
	case "web3_abi":
		var o struct {
			ABI string `json:"abi"`
		}
		_ = json.Unmarshal(req.Options, &o)
		writeJSON(w, 200, web3inv.AuditABI(o.ABI))
	default:
		writeErr(w, 400, "unsupported probe kind "+req.Kind)
	}
}

var (
	bundleKeyOnce sync.Once
	bundleKey     ed25519.PrivateKey
)

func evidenceBundleSigningKey() ed25519.PrivateKey {
	bundleKeyOnce.Do(func() {
		if raw := strings.TrimSpace(os.Getenv("THREATX_EVIDENCE_SIGNING_KEY")); raw != "" {
			if b, err := decodeB64(raw); err == nil && len(b) == ed25519.SeedSize {
				bundleKey = ed25519.NewKeyFromSeed(b)
				return
			}
		}
		_, priv, err := ed25519.GenerateKey(nil)
		if err == nil {
			bundleKey = priv
		}
	})
	return bundleKey
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "-_") {
		return base64RawURL(s)
	}
	return base64Std(s)
}

func (s *Server) findingEvidenceBundle(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	in := evidence.BundleInput{
		FindingID: f.ID, Name: firstNonEmptyValue(f.Name, f.VulnClass), Severity: f.Severity,
		Status: f.Status, Summary: f.Summary, Evidence: f.Evidence, Key: evidenceBundleSigningKey(),
	}
	// Attach bound traffic captures.
	if ft, err := s.m.pg.GetFindingTraffic(r.Context(), id); err == nil && ft != nil {
		es := s.evidenceStore()
		for _, b := range ft.Bindings {
			cap := evidence.Capture{
				Role: b.Role, Note: b.Note, Method: b.Snapshot.Method, URL: b.Snapshot.URL,
				Status: b.Snapshot.Status, ReqHead: b.Snapshot.ReqHead, RespHead: b.Snapshot.RespHead,
				CapturedAt: b.Snapshot.CreatedAt,
			}
			if es != nil {
				if body, _, err := es.OpenBody(b.Snapshot, "request"); err == nil && body != nil {
					cap.ReqBody, _ = io.ReadAll(io.LimitReader(body, 4<<20))
					_ = body.Close()
				}
				if body, _, err := es.OpenBody(b.Snapshot, "response"); err == nil && body != nil {
					cap.RespBody, _ = io.ReadAll(io.LimitReader(body, 4<<20))
					_ = body.Close()
				}
			}
			in.Captures = append(in.Captures, cap)
		}
	}
	// Attach retest records if any.
	if retests, err := s.m.pg.ListFindingRetests(id); err == nil && len(retests) > 0 {
		in.Retest = map[string]any{"retests": retests}
	}
	res, err := evidence.Build(in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="finding-%d-evidence-bundle.zip"`, id))
	w.Header().Set("X-Evidence-SHA256", res.Manifest.ManifestSHA)
	w.Header().Set("X-Evidence-Signature", res.Manifest.Signature)
	w.WriteHeader(200)
	_, _ = w.Write(res.Zip)
}

func (s *Server) findingReportAssistant(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platform == "" {
		platform = "hackerone"
	}
	af := report.AssistantFinding{
		ID: fmt.Sprintf("%d", f.ID), Title: firstNonEmptyValue(f.Name, f.VulnClass), Severity: f.Severity,
		Summary: f.Summary, Steps: firstNonEmptyValue(f.Report, f.Evidence), Impact: f.ExploitationResults,
		Evidence: f.Evidence, Remediation: f.Remediation,
	}
	if f.CvssScore != nil {
		af.CVSSScore = *f.CvssScore
	}
	// Try to recover a CVSS vector embedded in report/reference text.
	if m := cvssVectorRe.FindString(f.Report + " " + f.Refs + " " + f.Summary); m != "" {
		af.CVSS = m
	}
	md, err := report.RenderPlatformReport(platform, af)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var duplicates []report.DuplicateMatch
	if f.TaskID != nil {
		if fs, err := s.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: strconv.FormatInt(*f.TaskID, 10)}, 300); err == nil {
			q := report.FindingText{ID: fmt.Sprintf("%d", f.ID), Title: af.Title, VulnClass: f.VulnClass, Summary: f.Summary}
			var cands []report.FindingText
			for _, c := range fs {
				if c.ID == f.ID {
					continue
				}
				cands = append(cands, report.FindingText{ID: fmt.Sprintf("%d", c.ID), Title: firstNonEmptyValue(c.Name, c.VulnClass), VulnClass: c.VulnClass, Summary: c.Summary})
			}
			duplicates = report.FindDuplicates(q, cands, 0.25)
		}
	}
	writeJSON(w, 200, map[string]any{
		"finding_id": id, "platform": platform, "markdown": md,
		"redacted_markdown": report.RedactSecrets(md), "duplicates": duplicates,
	})
}

func firstNonEmptyValue(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

var cvssVectorRe = mustRegexp(`CVSS:3\.[01]/[A-Za-z:/]+`)

// ----- swarm API -----

func (s *Server) swarmStatus(w http.ResponseWriter, r *http.Request) {
	c := swarm.Default
	writeJSON(w, 200, map[string]any{
		"nodes": c.Nodes(time.Now()), "assignments": c.Assignments(),
		"schedules": c.Schedules(), "due": c.Due(time.Now()),
	})
}

func (s *Server) swarmRegisterNode(w http.ResponseWriter, r *http.Request) {
	var req swarm.Node
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if err := swarm.Default.RegisterNode(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, swarm.Default.Nodes(time.Now()))
}

func (s *Server) swarmHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || req.NodeID == "" {
		writeErr(w, 400, "node_id required")
		return
	}
	if err := swarm.Default.Heartbeat(req.NodeID); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) swarmAssign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID   string `json:"task_id"`
		NodeID   string `json:"node_id"`
		Priority int    `json:"priority"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	a, err := swarm.Default.Assign(req.TaskID, req.NodeID, req.Priority, req.Reason)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) swarmComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AssignmentID string `json:"assignment_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || req.AssignmentID == "" {
		writeErr(w, 400, "assignment_id required")
		return
	}
	if err := swarm.Default.CompleteAssignment(req.AssignmentID); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"completed": req.AssignmentID})
}

func (s *Server) swarmAddSchedule(w http.ResponseWriter, r *http.Request) {
	var req swarm.Schedule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	sc, err := swarm.Default.AddSchedule(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, sc)
}

func (s *Server) swarmDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	if !swarm.Default.RemoveSchedule(r.PathValue("id")) {
		writeErr(w, 404, "schedule not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) swarmWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, 400, "could not read body")
		return
	}
	secret := os.Getenv("THREATX_WEBHOOK_SECRET")
	sig := r.Header.Get("X-ThreatX-Signature")
	if sig == "" {
		sig = r.Header.Get("X-Hub-Signature-256")
	}
	res := swarm.ParseTrigger(body, secret, sig)
	if !res.Accepted {
		status := 400
		if strings.Contains(res.Error, "signature") {
			status = 401
		}
		writeJSON(w, status, res)
		return
	}
	writeJSON(w, 200, res)
}

// avoid unused imports if build tags change
var _ = bytes.NewReader
var _ = sha256.Sum256
var _ = context.Background

func base64Std(s string) ([]byte, error)    { return base64.StdEncoding.DecodeString(s) }
func base64RawURL(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
func mustRegexp(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }
