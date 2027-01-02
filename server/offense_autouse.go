package server

import (
	"log/slog"

	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/chains"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/traffic"
)

const offenseCatalogBodyLimit = 512 << 10

// seedOffenseAutouse runs the offense-tab capabilities that agents should use
// without an operator launch control: dead-host cache, route catalog, default
// auth roles, and an initial exploit-chain plan from existing findings.
func (e *Engine) seedOffenseAutouse(ctx context.Context, t *Task) {
	if e == nil || t == nil || e.m == nil || e.m.pg == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	pg := e.m.pg
	for _, label := range []string{"unauth", "userA", "userB", "admin"} {
		if _, err := pg.EnsureAuthRole(tid, label); err != nil {
			slog.Info(fmt.Sprintf("[offense] task %s auth role %s: %v", t.ID, label, err))
		}
	}

	hosts := offenseCatalogHosts(pg, tid)
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	var cataloged int
	for _, host := range hosts {
		if ctx.Err() != nil {
			return
		}
		if reason := lookupDeadHost(ctx, host); reason != "" {
			_ = pg.MarkDeadHost(tid, host, reason, time.Now().Add(6*time.Hour))
			continue
		}
		for _, path := range []string{"/", "/openapi.json", "/swagger.json", "/api/openapi.json"} {
			n, dead := catalogHostPath(ctx, client, pg, tid, host, path)
			cataloged += n
			if dead != "" {
				_ = pg.MarkDeadHost(tid, host, dead, time.Now().Add(6*time.Hour))
				break
			}
		}
	}
	if t.Store != nil {
		_, _ = t.Store.AppendActivity(db.Activity{
			Kind:    "system",
			Summary: fmt.Sprintf("offense autouse: cataloged %d routes across %d hosts; dead-host cache and auth roles ready", cataloged, len(hosts)),
		})
	}
	e.seedChainPlan(tid)
	e.seedSurfaceSchema(t)
}

func offenseCatalogHosts(pg *db.DB, taskID int64) []string {
	seen := map[string]bool{}
	var hosts []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(h, "*.")
		if h == "" || seen[h] || net.ParseIP(h) != nil {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	domains, _ := loadTaskSandboxScope(pg, taskID)
	for _, d := range domains {
		add(d)
	}
	if assets := pg.Assets(); assets != nil {
		if listed, err := assets.HostsByTask(taskID); err == nil {
			for _, h := range listed {
				add(h)
			}
		}
	}
	if len(hosts) > 12 {
		hosts = hosts[:12]
	}
	return hosts
}

func lookupDeadHost(ctx context.Context, host string) string {
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(rctx, host)
	if err != nil {
		return probe.DeadHostReason(err.Error(), 0, "")
	}
	return ""
}

func catalogHostPath(ctx context.Context, client *http.Client, pg *db.DB, taskID int64, host, path string) (int, string) {
	urls := []string{"https://" + host + path, "http://" + host + path}
	var lastErr string
	for _, raw := range urls {
		rctx, rcancel := context.WithTimeout(ctx, 8*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, raw, nil)
		if err != nil {
			rcancel()
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			rcancel()
			lastErr = err.Error()
			continue
		}
		defer rcancel()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, offenseCatalogBodyLimit))
		resp.Body.Close()
		if reason := probe.DeadHostReason(lastErr, resp.StatusCode, string(body)); reason != "" {
			return 0, reason
		}
		if resp.StatusCode == 429 || resp.StatusCode == 403 {
			_, _ = pg.NoteHostSignal(taskID, host, resp.StatusCode, retryAfter(resp), resp.StatusCode == 403)
		}
		routes := probe.ExtractCatalogRoutes(raw, string(body), path)
		entries := make([]db.RouteCatalogEntry, 0, len(routes)+1)
		entries = append(entries, db.RouteCatalogEntry{Method: "GET", URL: raw, Source: path, Confidence: "seed"})
		for _, r := range routes {
			entries = append(entries, db.RouteCatalogEntry{
				Method: r.Method, URL: r.URL, Protocol: r.Protocol, Operation: r.Operation, Source: r.Source, Confidence: r.Confidence,
			})
		}
		_ = pg.UpsertRouteCatalog(taskID, entries)
		return len(entries), ""
	}
	if reason := probe.DeadHostReason(lastErr, 0, ""); reason != "" {
		return 0, reason
	}
	return 0, ""
}

func retryAfter(resp *http.Response) time.Duration {
	if resp == nil {
		return 0
	}
	v := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 0
}

func (e *Engine) seedChainPlan(taskID int64) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	findings, err := e.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10), Sort: "severity"}, 200)
	if err != nil || len(findings) == 0 {
		return
	}
	in := make([]chains.Finding, 0, len(findings))
	for _, f := range findings {
		in = append(in, chains.Finding{
			ID: strconv.FormatInt(f.ID, 10), Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity,
			Summary: f.Summary, Evidence: f.Evidence, Status: f.Status,
		})
	}
	_ = chains.Synthesize(in)
}

func (e *Engine) seedSurfaceSchema(t *Task) {
	if e.m == nil || e.m.traffic == nil || e.m.pg == nil || t == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	metas, err := e.m.traffic.Search("", 0, 200)
	if err != nil || len(metas) == 0 {
		return
	}
	records := make([]traffic.SchemaRecord, 0, len(metas))
	entries := make([]db.RouteCatalogEntry, 0, len(metas))
	for _, m := range metas {
		records = append(records, traffic.SchemaRecord{Method: m.Method, URL: m.URL, ResponseStatus: m.Status})
		entries = append(entries, db.RouteCatalogEntry{Method: m.Method, URL: m.URL, Source: "traffic", Confidence: "traffic"})
	}
	_ = e.m.pg.UpsertRouteCatalog(tid, entries)
	schema := traffic.InferOpenAPI(records)
	if t.Store != nil {
		paths, _ := schema["paths"].(map[string]any)
		_, _ = t.Store.AppendActivity(db.Activity{
			Kind:    "system",
			Summary: fmt.Sprintf("offense autouse: surface schema inferred from %d traffic records (%d paths)", len(records), len(paths)),
		})
	}
}
