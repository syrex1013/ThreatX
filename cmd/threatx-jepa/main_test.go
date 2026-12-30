package main

import "testing"

func TestValidateListenLoopback(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8765", "localhost:8765", "[::1]:8765"} {
		if err := validateListen(ok); err != nil {
			t.Errorf("validateListen(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:8765", "192.168.1.10:8765", "188.0.0.1:8765", "bad"} {
		if err := validateListen(bad); err == nil {
			t.Errorf("validateListen(%q) = nil, want error", bad)
		}
	}
}
