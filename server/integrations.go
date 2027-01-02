package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/integrations"
)

func (s *Server) registerIntegrationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/integrations", s.listIntegrations)
	mux.HandleFunc("POST /api/integrations", s.saveIntegration)
	mux.HandleFunc("DELETE /api/integrations/{id}", s.deleteIntegration)
	mux.HandleFunc("POST /api/findings/{id}/push/{integration}", s.pushFindingIntegration)
	mux.HandleFunc("POST /api/findings/{id}/sync", s.syncFindingIntegrations)
	mux.HandleFunc("GET /api/findings/{id}/links", s.listFindingIntegrationLinks)
}

func decodeIntegrationConfig(raw json.RawMessage) (integrations.Config, error) {
	var cfg integrations.Config
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func maskIntegrationConfig(cfg json.RawMessage) json.RawMessage {
	var m map[string]any
	if json.Unmarshal(cfg, &m) != nil {
		return cfg
	}
	for _, k := range []string{"token", "secret", "password"} {
		if v, ok := m[k].(string); ok && v != "" {
			m[k] = "••••••••"
		}
	}
	out, _ := json.Marshal(m)
	return out
}

func (s *Server) listIntegrations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListIssueIntegrations()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for i := range items {
		items[i].Config = maskIntegrationConfig(items[i].Config)
	}
	writeJSON(w, 200, map[string]any{"integrations": items})
}

func (s *Server) saveIntegration(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name    string          `json:"name"`
		Kind    string          `json:"kind"`
		Config  json.RawMessage `json:"config"`
		Enabled *bool           `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		writeErr(w, 400, "name is required (1-100 chars)")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "github" && kind != "jira" && kind != "slack" && kind != "generic" {
		writeErr(w, 400, "kind must be github, jira, slack or generic")
		return
	}
	cfg, err := decodeIntegrationConfig(req.Config)
	if err != nil {
		writeErr(w, 400, "invalid config: "+err.Error())
		return
	}
	if kind == "github" && (cfg.Token == "" || !strings.Contains(cfg.Repo, "/")) {
		writeErr(w, 400, "github config requires token and repo (owner/name)")
		return
	}
	if kind == "jira" && (cfg.BaseURL == "" || cfg.Email == "" || cfg.Token == "" || cfg.Project == "") {
		writeErr(w, 400, "jira config requires base_url, email, token and project")
		return
	}
	if (kind == "slack" || kind == "generic") && cfg.WebhookURL == "" {
		writeErr(w, 400, kind+" config requires webhook_url")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	// Merge masked secrets from an existing row when the client echoes the mask.
	if existing, err := pg.ListIssueIntegrations(); err == nil {
		for _, it := range existing {
			if it.Name != name {
				continue
			}
			var oldCfg integrations.Config
			if json.Unmarshal(it.Config, &oldCfg) == nil {
				if cfg.Token == "••••••••" {
					cfg.Token = oldCfg.Token
				}
				if cfg.Email == oldCfg.Email && cfg.Token == "" {
					cfg.Token = oldCfg.Token
				}
				if cfg.WebhookURL == "" {
					cfg.WebhookURL = oldCfg.WebhookURL
				}
			}
		}
	}
	raw, _ := json.Marshal(cfg)
	item, err := pg.SaveIssueIntegration(name, kind, raw, enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	item.Config = maskIntegrationConfig(item.Config)
	s.auditRequest(r, "integration.save", name, map[string]any{"kind": kind, "enabled": enabled})
	writeJSON(w, 200, map[string]any{"integration": item})
}

func (s *Server) deleteIntegration(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad integration id")
		return
	}
	if err := pg.DeleteIssueIntegration(id); err != nil {
		writeErr(w, 404, "integration not found")
		return
	}
	s.auditRequest(r, "integration.delete", strconv.FormatInt(id, 10), map[string]any{"id": id})
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) publicBaseURL(r *http.Request) string {
	if s != nil && s.m != nil && s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting("notify_public_base_url"); err == nil && ok && strings.TrimSpace(raw) != "" {
			return strings.TrimSpace(raw)
		}
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func findingIssueBody(f *db.DBFinding) string {
	parts := []string{}
	if s := strings.TrimSpace(f.Summary); s != "" {
		parts = append(parts, "**Summary:** "+s)
	}
	if s := strings.TrimSpace(f.Evidence); s != "" {
		parts = append(parts, "**Evidence:**\n"+s)
	}
	if s := strings.TrimSpace(f.Report); s != "" {
		parts = append(parts, "**Report:**\n"+s)
	}
	parts = append(parts, fmt.Sprintf("**Finding ID:** %d", f.ID))
	return strings.Join(parts, "\n\n")
}

func (s *Server) pushFindingIntegration(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := pathInt(r, "id")
	if !ok || fid <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	integID, ok := pathInt(r, "integration")
	if !ok || integID <= 0 {
		writeErr(w, 400, "bad integration id")
		return
	}
	f, err := pg.GetFinding(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	integ, err := pg.GetIssueIntegration(integID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if integ == nil || !integ.Enabled {
		writeErr(w, 404, "integration not found or disabled")
		return
	}
	cfg, err := decodeIntegrationConfig(integ.Config)
	if err != nil {
		writeErr(w, 400, "invalid integration config")
		return
	}
	title := "[ThreatX] " + firstNonEmptyValue(f.Name, f.VulnClass)
	issue := integrations.Issue{
		FindingID: f.ID, Title: title, Body: findingIssueBody(f), Severity: f.Severity, Status: f.Status,
		URL: strings.TrimRight(s.publicBaseURL(r), "/") + "/function/findings/" + strconv.FormatInt(f.ID, 10),
	}
	res, err := integrations.Push(r.Context(), integ.Kind, cfg, issue, nil)
	if err != nil {
		writeErr(w, 502, "push failed: "+err.Error())
		return
	}
	link, err := pg.SaveFindingExternalLink(f.ID, integ.ID, res.ExternalID, res.URL, res.State)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditRequest(r, "finding.integration_push", strconv.FormatInt(f.ID, 10), map[string]any{"integration": integ.Name, "external_id": res.ExternalID})
	writeJSON(w, 200, map[string]any{"link": link})
}

func (s *Server) syncFindingIntegrations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := pathInt(r, "id")
	if !ok || fid <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	links, err := pg.ListFindingExternalLinks(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	comment := "ThreatX finding status: " + f.Status
	if strings.TrimSpace(f.VerificationNote) != "" {
		comment += " (" + f.VerificationNote + ")"
	}
	synced, failed := 0, 0
	var errs []string
	for _, link := range links {
		integ, ierr := pg.GetIssueIntegration(link.IntegrationID)
		if ierr != nil || integ == nil || !integ.Enabled {
			continue
		}
		cfg, cerr := decodeIntegrationConfig(integ.Config)
		if cerr != nil {
			continue
		}
		if serr := integrations.Sync(r.Context(), integ.Kind, cfg, link.ExternalID, f.Status, comment, nil); serr != nil {
			failed++
			errs = append(errs, integ.Name+": "+serr.Error())
			continue
		}
		state := "open"
		switch f.Status {
		case "fixed", "resolved", "false_positive", "ignored", "duplicate":
			state = "closed"
		}
		_, _ = pg.SaveFindingExternalLink(fid, link.IntegrationID, link.ExternalID, link.URL, state)
		synced++
	}
	s.auditRequest(r, "finding.integration_sync", strconv.FormatInt(fid, 10), map[string]any{"synced": synced, "failed": failed})
	writeJSON(w, 200, map[string]any{"synced": synced, "failed": failed, "errors": errs})
}

func (s *Server) listFindingIntegrationLinks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := pathInt(r, "id")
	if !ok || fid <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	links, err := pg.ListFindingExternalLinks(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"links": links})
}
