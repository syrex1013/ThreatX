package server

import (
	"fmt"
	"log/slog"

	"encoding/json"
	"net/http"
	"strconv"
)

func (s *Server) registerNotificationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/notifications", s.listNotifications)
	mux.HandleFunc("POST /api/notifications/read", s.markNotificationsRead)
}

type notificationDTO struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	TaskID    string `json:"task_id"`
	TaskName  string `json:"task_name"`
	IntentID  string `json:"intent_id"`
	Question  string `json:"question"`
	CreatedAt string `json:"created_at"`
	Read      bool   `json:"read"`
}

func (s *Server) listNotifications(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeJSON(w, http.StatusOK, map[string]any{"notifications": []notificationDTO{}})
		return
	}
	rows, err := s.m.pg.ListPendingOperatorInputs()
	if err != nil {
		slog.Info(fmt.Sprintf("[notifications] list pending operator input: %v", err))
		writeErr(w, http.StatusInternalServerError, "failed to list notifications")
		return
	}
	out := make([]notificationDTO, 0, len(rows))
	for _, row := range rows {
		out = append(out, notificationDTO{
			ID:        "operator:" + strconv.FormatInt(row.TaskID, 10) + ":" + strconv.FormatInt(row.IntentID, 10),
			Kind:      "operator_input",
			TaskID:    strconv.FormatInt(row.TaskID, 10),
			TaskName:  row.TaskName,
			IntentID:  strconv.FormatInt(row.IntentID, 10),
			Question:  row.Question,
			CreatedAt: rfc3339(row.CreatedAt),
			Read:      row.Read,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"notifications": out})
}

func (s *Server) markNotificationsRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
		All bool     `json:"all"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	switch {
	case req.All, len(req.IDs) > 0:
	default:
		writeErr(w, http.StatusBadRequest, "ids or all is required")
		return
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		writeJSON(w, http.StatusOK, map[string]any{"marked": 0})
		return
	}
	var marked int
	var err error
	if req.All {
		marked, err = s.m.pg.MarkAllOperatorNotificationsRead()
	} else {
		marked, err = s.m.pg.MarkOperatorNotificationsRead(req.IDs)
	}
	if err != nil {
		slog.Info(fmt.Sprintf("[notifications] mark read: %v", err))
		writeErr(w, http.StatusInternalServerError, "failed to mark notifications read")
		return
	}
	s.invalidateUITopic("notifications")
	writeJSON(w, http.StatusOK, map[string]any{"marked": marked})
}
