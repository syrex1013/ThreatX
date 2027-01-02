package integrations

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPushAndSyncAllKinds(t *testing.T) {
	var gotPath, gotMethod, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod, gotAuth = r.URL.Path, r.Method, r.Header.Get("Authorization")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.Contains(r.URL.Path, "/repos/o/r/issues"):
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 42, "html_url": "https://github.test/o/r/issues/42", "state": "open"})
		case strings.Contains(r.URL.Path, "/rest/api/2/issue"):
			_ = json.NewEncoder(w).Encode(map[string]any{"key": "SEC-9", "self": "http://jira.test/rest/api/2/issue/1"})
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	gh := Config{Token: "tok", Repo: "o/r", APIBase: srv.URL}
	res, err := Push(ctx, "github", gh, Issue{FindingID: 1, Title: "SQLi", Body: "b", Severity: "high"}, srv.Client())
	if err != nil || res.ExternalID != "42" || res.URL == "" || gotPath != "/repos/o/r/issues" || gotMethod != "POST" {
		t.Fatalf("github push: %+v err=%v path=%s method=%s", res, err, gotPath, gotMethod)
	}
	if err := Sync(ctx, "github", gh, "42", "fixed", "closed now", srv.Client()); err != nil {
		t.Fatalf("github sync: %v", err)
	}
	if gotMethod != "PATCH" || gotPath != "/repos/o/r/issues/42" {
		t.Fatalf("github sync request: %s %s", gotMethod, gotPath)
	}

	jira := Config{BaseURL: srv.URL, Email: "e@x", Token: "t", Project: "SEC"}
	res, err = Push(ctx, "jira", jira, Issue{Title: "SSRF", Body: "b"}, srv.Client())
	if err != nil || res.ExternalID != "SEC-9" || !strings.Contains(res.URL, "/browse/SEC-9") || !strings.HasPrefix(gotAuth, "Basic ") {
		t.Fatalf("jira push: %+v err=%v auth=%q", res, err, gotAuth)
	}
	if err := Sync(ctx, "jira", jira, "SEC-9", "confirmed", "note", srv.Client()); err != nil {
		t.Fatalf("jira sync: %v", err)
	}

	slack := Config{WebhookURL: srv.URL + "/hook"}
	res, err = Push(ctx, "slack", slack, Issue{Title: "XSS", Body: "b", Severity: "low"}, srv.Client())
	if err != nil || res.State != "sent" {
		t.Fatalf("slack push: %+v err=%v", res, err)
	}
	gen := Config{WebhookURL: srv.URL + "/generic"}
	res, err = Push(ctx, "generic", gen, Issue{FindingID: 5, Title: "Info", Body: "b"}, srv.Client())
	if err != nil {
		t.Fatalf("generic push: %v", err)
	}
	if _, err := Push(ctx, "github", Config{}, Issue{}, srv.Client()); err == nil {
		t.Fatal("github without token must error")
	}
}
