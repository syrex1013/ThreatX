package oob

import (
	"net/http"
	"testing"
	"time"
)

func TestOOBPublicBaseRewritesTokenURL(t *testing.T) {
	s := NewServer("", "https://oob.example:8443")
	base, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tok, err := s.Issue(3, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://oob.example:8443/" + tok.Value
	if tok.URL != want {
		t.Fatalf("token URL = %q, want %q", tok.URL, want)
	}
	// The listener itself stays local; hits arrive on the loopback base.
	resp, err := http.Get(base + "/" + tok.Value)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("callback status = %d", resp.StatusCode)
	}
	if hits := s.Hits(3, tok.Value); len(hits) != 1 {
		t.Fatalf("hits = %+v", s.Hits(3, tok.Value))
	}
}
