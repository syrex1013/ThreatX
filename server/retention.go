package server

import (
	"fmt"
	"log/slog"

	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func settingInt(pg *db.DB, key string, def int) int {
	if pg == nil {
		return def
	}
	raw, ok, err := pg.GetSetting(key)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return def
	}
	return n
}

func settingBool(pg *db.DB, key string, def bool) bool {
	if pg == nil {
		return def
	}
	raw, ok, err := pg.GetSetting(key)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return def
}

// retentionConfig reads the retention policy from settings (defaults:
// enabled, activity 90d, llm_records 30d, llm_usage 180d, audit 365d).
func (s *Server) retentionConfig() db.RetentionConfig {
	pg := s.m.pg
	return db.RetentionConfig{
		Enabled:        settingBool(pg, "retention_enabled", true),
		ActivityDays:   settingInt(pg, "retention_activity_days", 90),
		LLMRecordsDays: settingInt(pg, "retention_llm_records_days", 30),
		LLMUsageDays:   settingInt(pg, "retention_llm_usage_days", 180),
		AuditDays:      settingInt(pg, "retention_audit_days", 365),
	}
}

func (s *Server) retentionPreview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cfg := s.retentionConfig()
	res, err := pg.PreviewRetention(r.Context(), cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"config": cfg, "preview": res})
}

func (s *Server) retentionRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cfg := s.retentionConfig()
	res, err := pg.RunRetention(r.Context(), cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditRequest(r, "retention.run", "operational", map[string]any{"deleted": res.Deleted, "rolled_up_usage": res.RolledUpUsage})
	writeJSON(w, 200, map[string]any{"config": cfg, "result": res})
}

// sweepRetention runs retention at most once per 24h.
func (sc *Scheduler) sweepRetention() {
	now := time.Now()
	sc.retentionMu.Lock()
	if !sc.lastRetentionSweep.IsZero() && now.Sub(sc.lastRetentionSweep) < 24*time.Hour {
		sc.retentionMu.Unlock()
		return
	}
	sc.lastRetentionSweep = now
	sc.retentionMu.Unlock()
	if sc.s == nil || sc.s.m == nil || sc.s.m.pg == nil {
		return
	}
	cfg := sc.s.retentionConfig()
	if !cfg.Enabled {
		return
	}
	if _, err := sc.s.m.pg.RunRetention(context.Background(), cfg); err != nil {
		slog.Info(fmt.Sprintf("[retention] sweep failed: %v", err))
	}
}
