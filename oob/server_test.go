package oob

import (
	"net/http"
	"testing"
	"time"
)

func TestOOBTokenCorrelationAndIsolation(t *testing.T) {
	s := NewServer("")
	base, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	tok, err := s.Issue(7, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// A hit against the issued URL is recorded for that task.
	resp, err := http.Get(base + "/" + tok.Value)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("callback status = %d", resp.StatusCode)
	}
	hits := s.Hits(7, tok.Value)
	if len(hits) != 1 || hits[0].Token != tok.Value {
		t.Fatalf("hits = %+v", hits)
	}
	// Task isolation: another task cannot see the token.
	if hits := s.Hits(8, tok.Value); len(hits) != 0 {
		t.Fatalf("token leaked to another task: %+v", hits)
	}
	// An unknown token gets 404 and records nothing.
	resp2, err := http.Get(base + "/unknown-token")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown token status = %d", resp2.StatusCode)
	}
}

func TestOOBTokenExpiry(t *testing.T) {
	now := time.Unix(100, 0)
	s := NewServer("")
	s.now = func() time.Time { return now }
	if _, err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tok, _ := s.Issue(1, time.Minute)
	if len(s.Tokens(1)) != 1 {
		t.Fatal("token not issued")
	}
	now = now.Add(2 * time.Minute)
	if len(s.Tokens(1)) != 0 {
		t.Fatal("expired token not cleaned up")
	}
	if hits := s.Hits(1, tok.Value); len(hits) != 0 {
		t.Fatal("expired token still resolves hits")
	}
}
