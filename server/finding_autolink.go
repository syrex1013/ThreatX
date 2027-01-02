package server

import (
	"log/slog"

	"context"
	"time"
)

const settingFindingTrafficAutoLinkBackfill = "finding_traffic_autolink_backfill_v1"

// backfillAutoLinkedFindingTraffic links existing unbound findings to matching
// captured traffic once after this release. New findings are linked inline by
// evidence.Store.Record.
func (s *Server) backfillAutoLinkedFindingTraffic() {
	if s == nil || s.m == nil || s.m.pg == nil || s.m.traffic == nil || s.ctx.Err() != nil {
		return
	}
	if v, _, _ := s.m.pg.GetSetting(settingFindingTrafficAutoLinkBackfill); v == "true" {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
	defer cancel()
	n, err := s.evidenceStore().AutoLinkUnboundFindings(ctx, 500)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("[evidence] auto-link backfill failed", "err", err)
		}
		return
	}
	_ = s.m.pg.SetSetting(settingFindingTrafficAutoLinkBackfill, "true")
	if n > 0 {
		slog.Info("[evidence] auto-linked captured traffic for existing findings", "count", n)
	}
}
