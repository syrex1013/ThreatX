package server

import (
	"log/slog"

	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/traffic"
)

const bootstrapFactSubtype = "bootstrap"

// bootstrapTask runs the zero-LLM deterministic bootstrapping pipeline at task
// start: TLS/HTTP fingerprint, tech stack, passive WAF/honeypot detection,
// HTML surface (links/forms/auth), JS bundles + sourcemaps, OpenAPI/GraphQL
// route extraction. Results populate the asset graph and route catalog before
// the planner's first round. Bounded and idempotent per task.
func (e *Engine) bootstrapTask(ctx context.Context, t *Task) {
	if e == nil || t == nil || t.Store == nil || e.m == nil || e.m.pg == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	if hasBootstrapFact(t.Store) {
		return
	}
	rawURL := firstGoalURL(t.Goal + " " + t.Description)
	if rawURL == "" {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return
	}
	ctx = intercept.WithTargetScope(ctx, t.targetScope(intercept.DefaultTargetWaitBound))
	if res := intercept.GateRenderedURL(ctx, "bootstrap", rawURL); res.Code != "" {
		return
	}
	tr := fingerprintTransport()
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			if len(via) > 0 && !sameTargetScope(via[0].URL, req.URL) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	res := probe.Bootstrap(ctx, client, rawURL, probe.BootstrapOptions{})
	if res.Error != "" && res.Status == 0 {
		slog.Info(fmt.Sprintf("[bootstrap] task %s (%s): %s", t.ID, rawURL, res.Error))
		return
	}
	fp := traffic.AnalyzeResponse(res.Status, res.Headers, res.BodySample)

	// 1. Asset graph: HTTP service + discovered endpoint assets.
	as := e.m.Assets()
	if as != nil {
		auth := make([]map[string]any, 0, len(res.Surface.Auth))
		for _, a := range res.Surface.Auth {
			auth = append(auth, map[string]any{"url": a, "source": "bootstrap"})
		}
		svcURL := res.FinalURL
		if svcURL == "" {
			svcURL = rawURL
		}
		status := res.Status
		length := int64(len(res.BodySample))
		svcID, _ := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: svcURL, Technologies: res.TechStack, StatusCode: &status,
			ContentLength: &length, PageTitle: res.Title, Auth: auth, TaskID: tid,
		})
		if svcID > 0 {
			_ = as.SetTaskAssetSource(tid, svcID, "task", "deterministic bootstrap", nil)
		}
		for _, r := range res.Routes {
			if r.URL == "" || r.Method == "" {
				continue
			}
			_, _ = as.UpsertEndpoint(db.UpsertEndpointReq{URL: r.URL, Method: r.Method, TaskID: tid})
		}
	}
	// Depth-first trigger: immediately enqueue one targeted verification intent
	// for a high-signal anchored route instead of waiting for breadth-first
	// enumeration to finish.
	base := res.FinalURL
	if base == "" {
		base = rawURL
	}
	for _, r := range res.Routes {
		if depthFirstForRoute(t.Store, tid, base, r.URL, r.Method) > 0 {
			break
		}
	}
	if as != nil {
		if len(fp.WAF) > 0 || len(fp.Honeypot) > 0 {
			host := strings.ToLower(u.Hostname())
			reason := strings.Join(fp.Labels, ", ")
			_, _ = as.AddFailedAngle(tid, "system", host, "passive WAF/honeypot signature on "+rawURL, reason)
		}
	}

	// 2. Route catalog (planner/worker route_catalog block).
	entries := make([]db.RouteCatalogEntry, 0, len(res.Routes)+1)
	entries = append(entries, db.RouteCatalogEntry{Method: "GET", URL: rawURL, Source: "bootstrap", Confidence: "seed"})
	for _, r := range res.Routes {
		entries = append(entries, db.RouteCatalogEntry{
			Method: r.Method, URL: r.URL, Protocol: r.Protocol, Operation: r.Operation,
			Source: "bootstrap:" + r.Source, Confidence: r.Confidence,
		})
	}
	_ = e.m.pg.UpsertRouteCatalog(tid, entries)

	// 3. Fact node carrying the pre-populated surface for the planner turn 1.
	summary := fmt.Sprintf("Deterministic bootstrap %s: HTTP %d (%s), tech=[%s], routes=%d, forms=%d, scripts=%d, feature_flags=%d, graphql_ops=%d",
		rawURL, res.Status, res.Proto, strings.Join(res.TechStack, ","), len(res.Routes), len(res.Surface.Forms),
		len(res.Surface.Scripts), len(res.FeatureFlags), len(res.GraphQLOps))
	if len(fp.Labels) > 0 {
		summary += ", passive=[" + strings.Join(fp.Labels, ",") + "]"
	}
	payload := map[string]any{
		"subtype":       bootstrapFactSubtype,
		"summary":       summary,
		"source":        "tool_output",
		"confidence":    "observed",
		"bootstrap":     res,
		"passive":       fp,
		"tech_stack":    res.TechStack,
		"routes":        res.Routes,
		"forms":         res.Surface.Forms,
		"auth_paths":    res.Surface.Auth,
		"feature_flags": res.FeatureFlags,
		"graphql_ops":   res.GraphQLOps,
	}
	ev, _ := json.Marshal(map[string]any{"url": rawURL, "status": res.Status, "routes": len(res.Routes), "labels": fp.Labels})
	payload["evidence"] = string(ev)
	factID, ferr := t.Store.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if ferr == nil && factID > 0 {
		if origin, _ := t.Store.OriginFactID(); origin > 0 {
			_ = t.Store.Link(origin, db.RelYields, factID)
		}
	}
	e.emitActivity(t, db.Activity{
		Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("deterministic bootstrap: %d routes, %d forms, %d scripts, tech=%s", len(res.Routes), len(res.Surface.Forms), len(res.Surface.Scripts), strings.Join(res.TechStack, ",")),
	})
}

func hasBootstrapFact(ts *db.ExplorationStore) bool {
	if ts == nil || ts.DB() == nil {
		return false
	}
	var exists bool
	err := ts.DB().QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='fact' AND payload->>'subtype'=$2)`, ts.ID(), bootstrapFactSubtype).Scan(&exists)
	return err == nil && exists
}
