package server

import "net/http"

// registerDirectoryRoutes registers the directory (assets, companies, engagements, reports) route group on mux.
func (s *Server) registerDirectoryRoutes(mux *http.ServeMux) {
	// asset system
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/assets/counts", s.assetCounts)
	mux.HandleFunc("POST /api/assets", s.insertAssets)
	mux.HandleFunc("DELETE /api/assets", s.deleteAssets)

	// company system
	mux.HandleFunc("GET /api/companies", s.listCompanies)
	mux.HandleFunc("POST /api/companies", s.createCompany)
	mux.HandleFunc("GET /api/companies/{id}", s.getCompany)
	mux.HandleFunc("DELETE /api/companies/{id}", s.deleteCompany)
	mux.HandleFunc("POST /api/companies/{id}/scope", s.addCompanyScope)
	mux.HandleFunc("POST /api/companies/reattribute", s.reattribute)

	mux.HandleFunc("GET /api/engagements", s.listEngagements)
	mux.HandleFunc("POST /api/engagements", s.createEngagement)
	mux.HandleFunc("GET /api/engagements/{id}", s.getEngagement)
	mux.HandleFunc("GET /api/engagements/{id}/surface-diff", s.engagementSurfaceDiff)
	mux.HandleFunc("PATCH /api/engagements/{id}", s.updateEngagement)
	mux.HandleFunc("DELETE /api/engagements/{id}", s.deleteEngagement)
	mux.HandleFunc("PUT /api/engagements/{id}/companies", s.setEngagementCompanies)
	mux.HandleFunc("POST /api/engagements/{id}/tasks", s.assignEngagementTasks)
	mux.HandleFunc("DELETE /api/engagements/{id}/tasks/{taskId}", s.unassignEngagementTask)
	mux.HandleFunc("POST /api/engagements/{id}/program/refetch", s.refetchEngagementProgram)
	mux.HandleFunc("GET /api/reports", s.listReports)
	mux.HandleFunc("POST /api/reports", s.createReport)
	mux.HandleFunc("GET /api/reports/candidates", s.reportCandidates)
	mux.HandleFunc("GET /api/reports/{id}", s.getReportDetail)
	mux.HandleFunc("PATCH /api/reports/{id}", s.updateReport)
	mux.HandleFunc("DELETE /api/reports/{id}", s.deleteReport)
	mux.HandleFunc("GET /api/reports/{id}/markdown", s.reportMarkdown)
	mux.HandleFunc("GET /api/reports/sarif", s.sarifExport)
	mux.HandleFunc("POST /api/evidence/verify-bundle", s.verifyEvidenceBundle)
}
