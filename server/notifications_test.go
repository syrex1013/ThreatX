package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMarkNotificationsReadWithoutDB(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/notifications/read", strings.NewReader(`{"all":true}`))
	rec := httptest.NewRecorder()
	s.markNotificationsRead(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"marked":0`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestMarkNotificationsReadRequiresIDsOrAll(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/notifications/read", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	s.markNotificationsRead(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestListNotificationsWithoutDB(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/notifications", nil)
	rec := httptest.NewRecorder()
	s.listNotifications(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"notifications":[]`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
}
