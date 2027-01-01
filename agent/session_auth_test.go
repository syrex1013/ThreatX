package agent

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithSessionAuthSwapsStaleHeader(t *testing.T) {
	gotCh := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCh <- r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	prev := getSessionAuthHook()
	t.Cleanup(func() { SetSessionAuthHook(prev) })
	SetSessionAuthHook(func(host string, h http.Header) {
		if host == "127.0.0.1" && h.Get("Cookie") == "sid=old" {
			h.Set("Cookie", "sid=new")
		}
	})

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "sid=old")
	resp, err := withSessionAuth(&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := <-gotCh; got != "sid=new" {
		t.Fatalf("server saw Cookie %q, want sid=new", got)
	}
	if got := req.Header.Get("Cookie"); got != "sid=old" {
		t.Fatalf("caller request was mutated to %q", got)
	}
}
