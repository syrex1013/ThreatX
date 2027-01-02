package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/report"
)

// sarifExport serves findings as SARIF 2.1.0 (?task_id= or ?engagement_id=).
func (s *Server) sarifExport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var findings []*db.DBFinding
	if taskID := strings.TrimSpace(r.URL.Query().Get("task_id")); taskID != "" {
		list, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: taskID}, nil)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		findings = append(findings, list...)
	} else if engStr := strings.TrimSpace(r.URL.Query().Get("engagement_id")); engStr != "" {
		engID, err := strconv.ParseInt(engStr, 10, 64)
		if err != nil || engID <= 0 {
			writeErr(w, 400, "invalid engagement_id")
			return
		}
		tasks, err := pg.Engagements().EngagementTaskIDs(engID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		for _, tid := range tasks {
			list, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(tid, 10)}, nil)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			findings = append(findings, list...)
		}
	} else {
		writeErr(w, 400, "task_id or engagement_id is required")
		return
	}
	var assetIDs []int64
	seenAsset := map[int64]bool{}
	for _, f := range findings {
		for _, id := range f.AssetIDs {
			if !seenAsset[id] {
				seenAsset[id] = true
				assetIDs = append(assetIDs, id)
			}
		}
	}
	urls := map[int64]string{}
	if len(assetIDs) > 0 && s.m.pg != nil {
		if assets, err := s.m.pg.Assets().GetByIDs(assetIDs); err == nil {
			for _, a := range assets {
				u := strings.TrimSpace(a.URL)
				if u == "" {
					u = strings.TrimSpace(a.Domain)
				}
				if u == "" {
					u = strings.TrimSpace(a.IP)
				}
				urls[a.ID] = u
			}
		}
	}
	out := report.BuildSARIF(findings, urls, BuildVersion)
	w.Header().Set("Content-Disposition", `attachment; filename="threatx-findings.sarif"`)
	writeJSON(w, 200, out)
}
