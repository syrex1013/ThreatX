package server

import (
	"log"
	"net/http"
	"strconv"
)

type notificationDTO struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	TaskID    string `json:"task_id"`
	TaskName  string `json:"task_name"`
	IntentID  string `json:"intent_id"`
	Question  string `json:"question"`
	CreatedAt string `json:"created_at"`
}

func (s *Server) listNotifications(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, http.StatusOK, map[string]any{"notifications": []notificationDTO{}})
		return
	}
	rows, err := s.m.pg.ListPendingOperatorInputs()
	if err != nil {
		log.Printf("[notifications] list pending operator input: %v", err)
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
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"notifications": out})
}
