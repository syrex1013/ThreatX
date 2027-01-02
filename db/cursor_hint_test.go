package db

import "testing"

func TestCursorCredentialHint(t *testing.T) {
	h := cursorCredentialHint(`{"access_token":"abcdefghijklmnopqrst","refresh_token":"x"}`)
	if h != "cursor-oauth…qrst" {
		t.Fatalf("hint = %q", h)
	}
}