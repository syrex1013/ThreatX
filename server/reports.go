package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/report"
)

const (
	reportMaxText     = 20000
	reportMaxShort    = 500
	reportDefaultMeth = "OWASP Top 10 2021, OWASP Testing Guide v4"
)

func (s *Server) reportStore() *db.ReportStore {
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.Reports()
}

func parseReportID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid id")
		return 0, false
	}
	return id, true
}

func writeReportStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrReportNotFound) {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	if errors.Is(err, db.ErrReportInvalid) {
		msg := err.Error()
		msg = strings.TrimPrefix(msg, db.ErrReportInvalid.Error()+": ")
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

func checkReportLengths(fields map[string]string, short map[string]string) string {
	for name, v := range fields {
		if utf8.RuneCountInString(v) > reportMaxText {
			return name + " too long"
		}
	}
	for name, v := range short {
		if utf8.RuneCountInString(v) > reportMaxShort {
			return name + " too long"
		}
	}
	return ""
}

// GET /api/reports
func (s *Server) listReports(w http.ResponseWriter, r *http.Request) {
	rs := s.reportStore()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	list, err := rs.ListReports()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]ReportDTO, 0, len(list))
	for _, sum := range list {
		rep := sum.Report
		out = append(out, reportFromDB(&rep, sum.FindingCount))
	}
	writeJSON(w, 200, map[string]any{"reports": out})
}

type reportCreateBody struct {
	Title           string  `json:"title"`
	ScopeKind       string  `json:"scope_kind"`
	TaskID          *int64  `json:"task_id"`
	EngagementID    *int64  `json:"engagement_id"`
	Status          string  `json:"status"`
	TargetName      string  `json:"target_name"`
	ClientName      string  `json:"client_name"`
	TesterName      string  `json:"tester_name"`
	TesterEmail     string  `json:"tester_email"`
	ScopeURLs       string  `json:"scope_urls"`
	AuthNote        string  `json:"auth_note"`
	Methodology     string  `json:"methodology"`
	ReportDate      *string `json:"report_date"`
	PlanningText    string  `json:"planning_text"`
	ExecutionText   string  `json:"execution_text"`
	ReportingText   string  `json:"reporting_text"`
	AdditionalNotes string  `json:"additional_notes"`
	FindingIDs      []int64 `json:"finding_ids"`
}

// POST /api/reports
func (s *Server) createReport(w http.ResponseWriter, r *http.Request) {
	rs := s.reportStore()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var body reportCreateBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Title) == "" {
		writeErr(w, 400, "title required")
		return
	}
	if body.Status != "" && body.Status != "draft" && body.Status != "final" {
		writeErr(w, 400, "status must be draft or final")
		return
	}
	longFields := map[string]string{
		"scope_urls": body.ScopeURLs, "auth_note": body.AuthNote, "methodology": body.Methodology,
		"planning_text": body.PlanningText, "execution_text": body.ExecutionText, "reporting_text": body.ReportingText,
		"additional_notes": body.AdditionalNotes, "client_name": body.ClientName, "tester_name": body.TesterName, "tester_email": body.TesterEmail,
	}
	shortFields := map[string]string{"title": body.Title, "target_name": body.TargetName}
	if msg := checkReportLengths(longFields, shortFields); msg != "" {
		writeErr(w, 400, msg)
		return
	}

	rep := db.Report{
		Title: body.Title, ScopeKind: body.ScopeKind, TaskID: body.TaskID, EngagementID: body.EngagementID,
		Status: body.Status, TargetName: body.TargetName, ClientName: body.ClientName, TesterName: body.TesterName,
		TesterEmail: body.TesterEmail, ScopeURLs: body.ScopeURLs, AuthNote: body.AuthNote, Methodology: body.Methodology,
		ReportDate: body.ReportDate, PlanningText: body.PlanningText, ExecutionText: body.ExecutionText,
		ReportingText: body.ReportingText, AdditionalNotes: body.AdditionalNotes, FindingIDs: body.FindingIDs,
	}
	// Prefill empty fields from scope.
	if rep.ScopeKind == "task" && rep.TaskID != nil {
		if t, err := s.m.pg.GetTask(*rep.TaskID); err == nil && t != nil {
			if rep.TargetName == "" {
				rep.TargetName = t.Description
			}
			if rep.ScopeURLs == "" {
				rep.ScopeURLs = t.Description
			}
		}
	}
	if rep.ScopeKind == "engagement" && rep.EngagementID != nil {
		if e, err := s.m.pg.Engagements().GetEngagement(*rep.EngagementID); err == nil && e != nil {
			if rep.TargetName == "" {
				rep.TargetName = e.Name
			}
			if rep.ClientName == "" {
				names := []string{}
				for _, cid := range e.CompanyIDs {
					if c, err := s.m.pg.Companies().GetCompany(cid); err == nil && c != nil && c.Name != "" {
						names = append(names, c.Name)
					}
				}
				rep.ClientName = strings.Join(names, ", ")
			}
		}
		if rep.ScopeURLs == "" {
			if urls, err := rs.EngagementScopeURLs(*rep.EngagementID); err == nil {
				rep.ScopeURLs = truncateRunes(urls, reportMaxText)
			}
		}
	}
	if strings.TrimSpace(rep.Methodology) == "" {
		rep.Methodology = reportDefaultMeth
	}

	created, err := rs.CreateReport(rep)
	if err != nil {
		writeReportStoreErr(w, err)
		return
	}
	writeJSON(w, 201, reportFromDB(created, len(created.FindingIDs)))
}

// GET /api/reports/candidates?task_id=|engagement_id=
func (s *Server) reportCandidates(w http.ResponseWriter, r *http.Request) {
	if s.reportStore() == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	taskRaw, engRaw := q.Get("task_id"), q.Get("engagement_id")
	if (taskRaw == "") == (engRaw == "") {
		writeErr(w, 400, "exactly one of task_id or engagement_id required")
		return
	}
	var fs []*db.DBFinding
	var err error
	if taskRaw != "" {
		id, perr := strconv.ParseInt(taskRaw, 10, 64)
		if perr != nil || id <= 0 {
			writeErr(w, 400, "invalid task_id")
			return
		}
		fs, err = s.m.pg.ListFindingsFiltered(db.FindingFilter{TaskID: taskRaw, VerificationStatus: "verified", Sort: "severity"}, 1000)
	} else {
		id, perr := strconv.ParseInt(engRaw, 10, 64)
		if perr != nil || id <= 0 {
			writeErr(w, 400, "invalid engagement_id")
			return
		}
		fs, err = s.m.pg.Reports().VerifiedFindingsForEngagement(id)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]FindingDTO, 0, len(fs))
	assets := s.resolveFindingAssets(fs)
	for _, f := range fs {
		out = append(out, findingFromDB(f, assets))
	}
	writeJSON(w, 200, map[string]any{"findings": out})
}

// GET /api/reports/{id}
func (s *Server) getReportDetail(w http.ResponseWriter, r *http.Request) {
	rs := s.reportStore()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseReportID(w, r)
	if !ok {
		return
	}
	rep, err := rs.GetReport(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, 404, "report not found")
		return
	}
	fs, err := s.m.pg.FindingsByIDs(rep.FindingIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	findings := make([]FindingDTO, 0, len(fs))
	assets := s.resolveFindingAssets(fs)
	for _, f := range fs {
		findings = append(findings, findingFromDB(f, assets))
	}
	writeJSON(w, 200, map[string]any{"report": reportFromDB(rep, len(rep.FindingIDs)), "findings": findings})
}

type reportPatchBody struct {
	Title           *string  `json:"title"`
	Status          *string  `json:"status"`
	TargetName      *string  `json:"target_name"`
	ClientName      *string  `json:"client_name"`
	TesterName      *string  `json:"tester_name"`
	TesterEmail     *string  `json:"tester_email"`
	ScopeURLs       *string  `json:"scope_urls"`
	AuthNote        *string  `json:"auth_note"`
	Methodology     *string  `json:"methodology"`
	ReportDate      *string  `json:"report_date"`
	PlanningText    *string  `json:"planning_text"`
	ExecutionText   *string  `json:"execution_text"`
	ReportingText   *string  `json:"reporting_text"`
	AdditionalNotes *string  `json:"additional_notes"`
	FindingIDs      *[]int64 `json:"finding_ids"`
}

// PATCH /api/reports/{id}
func (s *Server) updateReport(w http.ResponseWriter, r *http.Request) {
	rs := s.reportStore()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseReportID(w, r)
	if !ok {
		return
	}
	var body reportPatchBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	strVal := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	longFields := map[string]string{
		"scope_urls": strVal(body.ScopeURLs), "auth_note": strVal(body.AuthNote), "methodology": strVal(body.Methodology),
		"planning_text": strVal(body.PlanningText), "execution_text": strVal(body.ExecutionText), "reporting_text": strVal(body.ReportingText),
		"additional_notes": strVal(body.AdditionalNotes), "client_name": strVal(body.ClientName), "tester_name": strVal(body.TesterName), "tester_email": strVal(body.TesterEmail),
	}
	shortFields := map[string]string{"title": strVal(body.Title), "target_name": strVal(body.TargetName)}
	if msg := checkReportLengths(longFields, shortFields); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	upd := db.ReportUpdate{
		Title: body.Title, Status: body.Status, TargetName: body.TargetName, ClientName: body.ClientName,
		TesterName: body.TesterName, TesterEmail: body.TesterEmail, ScopeURLs: body.ScopeURLs, AuthNote: body.AuthNote,
		Methodology: body.Methodology, ReportDate: body.ReportDate, PlanningText: body.PlanningText,
		ExecutionText: body.ExecutionText, ReportingText: body.ReportingText, AdditionalNotes: body.AdditionalNotes,
		FindingIDs: body.FindingIDs,
	}
	updated, err := rs.UpdateReport(id, upd)
	if err != nil {
		writeReportStoreErr(w, err)
		return
	}
	writeJSON(w, 200, reportFromDB(updated, len(updated.FindingIDs)))
}

// DELETE /api/reports/{id}
func (s *Server) deleteReport(w http.ResponseWriter, r *http.Request) {
	rs := s.reportStore()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseReportID(w, r)
	if !ok {
		return
	}
	if err := rs.DeleteReport(id); err != nil {
		writeReportStoreErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

// GET /api/reports/{id}/markdown
func (s *Server) reportMarkdown(w http.ResponseWriter, r *http.Request) {
	rs := s.reportStore()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseReportID(w, r)
	if !ok {
		return
	}
	rep, err := rs.GetReport(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, 404, "report not found")
		return
	}
	fs, err := s.m.pg.FindingsByIDs(rep.FindingIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	body := report.TemplateMarkdown(report.TemplateInput{Report: rep, Findings: fs, GeneratedAt: time.Now()})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="report-%d.md"`, id))
	_, _ = w.Write([]byte(body))
}
