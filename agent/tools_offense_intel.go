package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/traffic"
)

func (t *ToolSet) deadHostTool() actool.CoreTool {
	return writeTool("dead_host",
		"Mark or list hosts the planner should skip. Mark NXDOMAIN and Cloudflare 1016/origin-DNS failures so workers do not retry retired hosts. List returns unexpired dead hosts for this task.",
		obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"mark", "list"}, "description": "mark a dead host or list cached hosts"},
			"host":   str("hostname"),
			"reason": str("nxdomain, cf-1016, or another unreachable reason"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("dead_host requires a task context"), nil
			}
			var a struct {
				Action, Host, Reason string
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			pg := t.as.DB()
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "list":
				rows, err := pg.ListDeadHosts(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"dead_hosts": rows})
			case "mark":
				if strings.TrimSpace(a.Host) == "" {
					return actool.Errorf("host is required"), nil
				}
				if err := pg.MarkDeadHost(t.taskID, a.Host, a.Reason, time.Now().Add(6*time.Hour)); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"marked": a.Host, "reason": a.Reason})
			default:
				return actool.Errorf("action must be mark or list"), nil
			}
		})
}

func (t *ToolSet) routeCatalogTool() actool.CoreTool {
	return writeTool("route_catalog",
		"Read or extend the task route catalog built from JS bundles, OpenAPI documents, and traffic before workers start. Use list before planning new endpoint tests.",
		obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"list"}, "description": "list cataloged routes"},
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("route_catalog requires a task context"), nil
			}
			rows, err := t.as.DB().ListRouteCatalog(t.taskID, 200)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"routes": rows})
		})
}

func (t *ToolSet) authMatrixTool() actool.CoreTool {
	return writeTool("auth_matrix",
		"Track role/session access checks for unauth, userA, userB, and admin. Record stores one observation (status + allowed/denied). List returns recent checks. Session cookies are stored hashed. vault lists RAM-only role handles synced by the operator; probe replays a URL under a vault role and records the result without revealing credentials.",
		obj(map[string]any{
			"action":       map[string]any{"type": "string", "enum": []string{"record", "list", "session", "vault", "probe"}, "description": "record a check, list checks, remember a session, list vault roles, or probe a URL under a vault role"},
			"role":         str("unauth | userA | userB | admin"),
			"url":          str("requested URL"),
			"method":       str("HTTP method"),
			"status":       map[string]any{"type": "integer", "description": "HTTP status"},
			"outcome":      str("allowed | denied | error"),
			"cookie":       str("session cookie value; stored hashed"),
			"header_names": str("auth header names used, never raw secrets"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("auth_matrix requires a task context"), nil
			}
			var a struct {
				Action, Role, URL, Method, Outcome, Cookie, HeaderNames string
				Status                                                  int
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			pg := t.as.DB()
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "list":
				rows, err := pg.ListAuthChecks(t.taskID, 50)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"checks": rows})
			case "session":
				role, err := pg.EnsureAuthRole(t.taskID, a.Role)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := pg.RecordAuthSession(t.taskID, role.ID, a.Cookie, a.HeaderNames, ""); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"role": role.Label, "stored": "hashed"})
			case "record":
				if _, err := pg.EnsureAuthRole(t.taskID, a.Role); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := pg.RecordAuthCheck(t.taskID, db.AuthCheck{RoleLabel: a.Role, Method: a.Method, URL: a.URL, Status: a.Status, Outcome: a.Outcome}); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"recorded": true})
			case "vault":
				metas := t.vaultRoleMetas()
				if metas == nil {
					metas = []traffic.VaultSessionMeta{}
				}
				return jsonResult(map[string]any{"roles": metas, "available": t.vaultRoleNames(), "note": "role handles only; raw cookies/headers never leave RAM"})
			case "probe":
				if strings.TrimSpace(a.URL) == "" || strings.TrimSpace(a.Role) == "" {
					return actool.Errorf("probe requires url and role"), nil
				}
				if strings.EqualFold(a.Role, "unauth") {
					// unauthenticated: plain client, no vault credentials
				}
				method := strings.ToUpper(strings.TrimSpace(a.Method))
				if method == "" {
					method = http.MethodGet
				}
				req, err := http.NewRequestWithContext(ctx, method, a.URL, nil)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var client = t.probeHTTPClient(ctx, "auth_matrix")
				if !strings.EqualFold(a.Role, "unauth") {
					client = t.probeHTTPClientForRole(ctx, "auth_matrix", a.Role)
				}
				resp, err := client.Do(req)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				resp.Body.Close()
				outcome := "allowed"
				if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
					outcome = "denied"
				} else if resp.StatusCode >= 400 {
					outcome = "error"
				}
				_, _ = pg.EnsureAuthRole(t.taskID, a.Role)
				_ = pg.RecordAuthCheck(t.taskID, db.AuthCheck{RoleLabel: a.Role, Method: method, URL: a.URL, Status: resp.StatusCode, Outcome: outcome})
				return jsonResult(map[string]any{"role": a.Role, "url": a.URL, "method": method, "status": resp.StatusCode, "outcome": outcome, "recorded": true})
			default:
				return actool.Errorf("action must be record, list, session, vault, or probe"), nil
			}
		})
}

func hostMatches(host string, hosts []string) bool {
	if len(hosts) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h != "" && (host == h || strings.HasSuffix(host, "."+h)) {
			return true
		}
	}
	return false
}

func deadHostsContext(taskID int64, as *db.AssetStore) string {
	return deadHostsContextForHosts(taskID, as, nil)
}

func deadHostsContextForHosts(taskID int64, as *db.AssetStore, hosts []string) string {
	if taskID <= 0 || as == nil || as.DB() == nil {
		return ""
	}
	rows, err := as.DB().ListDeadHosts(taskID)
	if err != nil || len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("### dead hosts (skip; do not retry)\n")
	for _, h := range rows {
		if !hostMatches(h.Host, hosts) {
			continue
		}
		fmt.Fprintf(&b, "- %s (%s)\n", h.Host, h.Reason)
	}
	if b.Len() == len("### dead hosts (skip; do not retry)\n") {
		return ""
	}
	return b.String()
}

func routeCatalogContext(taskID int64, as *db.AssetStore) string {
	return routeCatalogContextForHosts(taskID, as, nil, 30)
}

func routeCatalogContextForHosts(taskID int64, as *db.AssetStore, hosts []string, limit int) string {
	if taskID <= 0 || as == nil || as.DB() == nil {
		return ""
	}
	if limit <= 0 {
		limit = 30
	}
	rows, err := as.DB().ListRouteCatalog(taskID, limit)
	if err != nil || len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("### route catalog (JS/OpenAPI/traffic; test these before inventing paths)\n")
	for _, r := range rows {
		if u, err := url.Parse(r.URL); err == nil && u.Hostname() != "" && !hostMatches(u.Hostname(), hosts) {
			continue
		}
		fmt.Fprintf(&b, "- %s %s\n", r.Method, r.URL)
	}
	if b.Len() == len("### route catalog (JS/OpenAPI/traffic; test these before inventing paths)\n") {
		return ""
	}
	return b.String()
}

func authMatrixContext(taskID int64, as *db.AssetStore) string {
	return authMatrixContextForHosts(taskID, as, nil, 20)
}

func authMatrixContextForHosts(taskID int64, as *db.AssetStore, hosts []string, limit int) string {
	if taskID <= 0 || as == nil || as.DB() == nil {
		return ""
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := as.DB().ListAuthChecks(taskID, limit)
	if err != nil || len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("### auth matrix (record each role/URL check with auth_matrix; do not repeat the same check blindly)\n")
	for _, c := range rows {
		if u, err := url.Parse(c.URL); err == nil && u.Hostname() != "" && !hostMatches(u.Hostname(), hosts) {
			continue
		}
		fmt.Fprintf(&b, "- %s %s %s status=%d outcome=%s\n", c.RoleLabel, c.Method, c.URL, c.Status, c.Outcome)
	}
	if b.Len() == len("### auth matrix (record each role/URL check with auth_matrix; do not repeat the same check blindly)\n") {
		return ""
	}
	return b.String()
}

// Code-owned tails: survive a customized DB prompt so agents still see the tools.
const plannerOffenseIntelRules = "\n\n**Offense intel**: read dead_hosts, route_catalog, and auth_matrix situation blocks when present. Call dead_host, route_catalog, or auth_matrix to refresh them. Do not dispatch work against an unexpired dead host. Prefer cataloged JS/OpenAPI/traffic routes over invented paths. After findings exist, call chain_plan action=plan and dispatch the next unmet chain step as one serial intent. Dispatch auth checks across unauth, userA, userB, and admin on cataloged authenticated routes; workers must record those checks with auth_matrix."

const workerOffenseIntelRules = "\n\n**Offense intel**: before inventing paths, call route_catalog action=list or read the route_catalog block, then test cataloged routes first. If a host is NXDOMAIN or a Cloudflare 1016/origin-DNS failure, call dead_host action=mark; before retrying a host, call dead_host action=list and skip unexpired entries. After each role/URL access check, record it with auth_matrix (roles unauth, userA, userB, admin); list prior checks before repeating the same role and URL. Reuse task credentials with credential_matrix. After findings exist, call chain_plan action=plan and work the next unmet step. Use surface_schema when recorded traffic can infer request shapes."

const mainOffenseIntelRules = "\n\n**Offense intel**: when the operator asks about routes, unreachable hosts, or role access, call route_catalog, dead_host, or auth_matrix and answer from those results."

func hostFromMaybeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return raw
}
