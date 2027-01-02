package server

import (
	"log/slog"

	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/sandbox"
)

// SandboxClient is the subset of *sandbox.Client used by the panel server & engine.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
}

// WithSandbox configures the panel's sandbox execution mode ("required" or "off")
// and its threatx-runner client (CONTRACT.md §6).
func WithSandbox(client SandboxClient, mode string) Option {
	return func(s *Server) {
		s.sandboxClient = client
		s.sandboxMode = mode
	}
}

// LogSandboxOffBanner logs one prominent startup warning when THREATX_SANDBOX=off
// is explicitly selected (CONTRACT.md §6).
func LogSandboxOffBanner() {
	bar := strings.Repeat("!", 78)
	log.Print("[sandbox] " + bar)
	log.Print("[sandbox] !! WARNING: SANDBOX IS OFF (THREATX_SANDBOX=off) — EXPLICIT DEGRADED MODE.")
	log.Print("[sandbox] !! Agent commands will execute locally on the panel container instead of")
	log.Print("[sandbox] !! isolated per-task threatx-worker containers. Do not use with untrusted targets.")
	log.Print("[sandbox] " + bar)
}

// checkSandboxReady verifies threatx-runner is reachable and connected to Docker
// before starting a task in THREATX_SANDBOX=required mode.
func (s *Server) checkSandboxReady(ctx context.Context) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("%w: THREATX_SANDBOX=required but no runner client is configured (set THREATX_RUNNER_URL and THREATX_RUNNER_TOKEN)", sandbox.ErrRunnerUnavailable)
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	if err != nil {
		return fmt.Errorf("cannot start task: sandbox runner unavailable (%w)", err)
	}
	if !h.OK || !h.Docker {
		return fmt.Errorf("cannot start task: %w (health ok=%v docker=%v)", sandbox.ErrDockerUnavailable, h.OK, h.Docker)
	}
	return nil
}

// ReconcileIdleSandboxes deletes worker/proxy/network resources for every task
// that is not actively running. Covers leftovers after a crash or an older
// panel that only Kill'd processes on pause.
func (s *Server) ReconcileIdleSandboxes(ctx context.Context) {
	if s.sandboxClient == nil || s.sandboxMode != sandbox.ModeRequired || s.m == nil || s.m.pg == nil {
		return
	}
	pts, err := s.m.pg.ListTasks()
	if err != nil {
		slog.Info(fmt.Sprintf("[sandbox] reconcile list tasks: %v", err))
		return
	}
	removed := 0
	for _, pt := range pts {
		if pt == nil || pt.Status == "running" {
			continue
		}
		id := strconv.FormatInt(pt.ID, 10)
		dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, derr := s.sandboxClient.Delete(dctx, id)
		cancel()
		if derr != nil && !errors.Is(derr, sandbox.ErrNotFound) {
			slog.Info(fmt.Sprintf("[sandbox] reconcile delete task %s: %v", id, derr))
			continue
		}
		if derr == nil {
			removed++
		}
	}
	if removed > 0 {
		slog.Info(fmt.Sprintf("[sandbox] reconcile removed idle sandbox resources for %d task(s)", removed))
	}
}

// taskSandboxRunInfo builds the per-task sandbox metadata (including scope
// domains and CIDRs for the per-task egress proxy) from PostgreSQL.
func loadTaskSandboxScope(pg *db.DB, tid int64) (domains, cidrs []string) {
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d != "" && !seenDom[d] {
			seenDom[d] = true
			domains = append(domains, d)
		}
	}
	addCIDR := func(c string) {
		c = strings.TrimSpace(c)
		if c != "" && !seenCIDR[c] {
			seenCIDR[c] = true
			cidrs = append(cidrs, c)
		}
	}
	var companyIDs []int64
	seenComp := map[int64]bool{}
	if rows, err := pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false`, tid); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, dom, netStr, val string
			var compID int64
			if rows.Scan(&kind, &dom, &netStr, &val, &compID) == nil {
				switch kind {
				case "company":
					if compID > 0 && !seenComp[compID] {
						seenComp[compID] = true
						companyIDs = append(companyIDs, compID)
					}
				case "domain", "root_domain", "subdomain":
					if dom != "" {
						addDom(dom)
					} else {
						addDom(val)
					}
				case "cidr", "ip", "ip_range":
					if netStr != "" {
						addCIDR(netStr)
					} else {
						addCIDR(val)
					}
				}
			}
		}
	}
	// Company grants are frozen at operator-approval time in task_scope_egress.
	// Reading live company_scope/assets here let the planner's add_company_scope
	// widen an approved task's egress without a new operator decision.
	for _, cid := range companyIDs {
		entries, err := pg.CompanyEgressForTask(tid, cid)
		if err != nil {
			continue
		}
		for _, e := range entries {
			switch e.Kind {
			case "domain":
				addDom(e.Value)
			case "cidr":
				addCIDR(e.Value)
			}
		}
	}
	if rows, err := pg.Query(`SELECT kind, pattern FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow'`, tid); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, pat string
			if rows.Scan(&kind, &pat) == nil {
				switch kind {
				case "exact_domain", "domain_suffix":
					addDom(pat)
				case "cidr", "ip":
					addCIDR(pat)
				}
			}
		}
	}
	for _, d := range sandbox.ExtraEgressDomains() {
		addDom(d)
	}
	for _, d := range sandbox.ReadOnlyOSINTDomainSuffixes {
		addDom(d)
	}
	return domains, cidrs
}

// sandboxScopeRefreshTTL bounds how stale the per-task egress scope may be when
// refreshed for consecutive tool calls. Scope edits still apply within seconds.
const sandboxScopeRefreshTTL = 2 * time.Second

func taskSandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	info := agent.SandboxRunInfo{
		TaskID:  taskID,
		TaskDir: filepath.Join(dataDir, "tasks", taskID),
	}
	if pg == nil {
		return info
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info
	}
	info.ScopeDomains, info.ScopeCIDRs = loadTaskSandboxScope(pg, tid)
	// Live refresh: scope edits made while a task is running must reach the
	// runner's egress proxy and in-process sandbox policy without a task restart.
	// Cached briefly because this runs on every Bash tool call while one exec
	// can issue many commands back to back.
	var scopeMu sync.Mutex
	var cachedDomains, cachedCIDRs []string
	var cachedAt time.Time
	info.RefreshScope = func() ([]string, []string, error) {
		scopeMu.Lock()
		defer scopeMu.Unlock()
		if !cachedAt.IsZero() && time.Since(cachedAt) < sandboxScopeRefreshTTL {
			return cachedDomains, cachedCIDRs, nil
		}
		d, c := loadTaskSandboxScope(pg, tid)
		cachedDomains, cachedCIDRs, cachedAt = d, c, time.Now()
		return d, c, nil
	}
	return info
}
