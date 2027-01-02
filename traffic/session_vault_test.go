package traffic

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSessionVaultApplyOriginCSRFAndRedaction(t *testing.T) {
	v := NewSessionVault()
	meta, err := v.Put(VaultSession{
		TaskID: 7, Role: "userA", Origin: "https://app.example.com",
		Cookies:   map[string]string{"sid": "secret-cookie", "csrf_token": "csrf-val"},
		Headers:   map[string]string{"Authorization": "Bearer secret-token"},
		CSRF:      map[string]string{"csrf_token": "X-CSRF-Token"},
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(meta.Role, "secret") || meta.Role != "userA" {
		t.Fatalf("meta=%+v", meta)
	}
	raw, _ := json.Marshal(meta)
	if strings.Contains(string(raw), "secret-cookie") || strings.Contains(string(raw), "secret-token") || strings.Contains(string(raw), "csrf-val") {
		t.Fatalf("metadata leaked secrets: %s", raw)
	}
	// Origin scope: wrong origin is a no-op.
	h := http.Header{}
	if v.Apply(7, "userA", "https://evil.example.com/x", h) {
		t.Fatal("must not apply outside origin scope")
	}
	if h.Get("Cookie") != "" || h.Get("Authorization") != "" {
		t.Fatalf("headers unexpectedly modified: %v", h)
	}
	// Correct origin injects cookies, auth header and csrf double-submit header.
	h = http.Header{}
	if !v.Apply(7, "userA", "https://app.example.com/api/me", h) {
		t.Fatal("expected apply on origin")
	}
	if !strings.Contains(h.Get("Cookie"), "sid=secret-cookie") || h.Get("Authorization") != "Bearer secret-token" || h.Get("X-CSRF-Token") != "csrf-val" {
		t.Fatalf("headers=%v", h)
	}
	// Missing role fails.
	if _, ok := v.Get(7, "userB"); ok {
		t.Fatal("userB should not exist")
	}
	// Expiry.
	v.nowFn = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, ok := v.Get(7, "userA"); ok {
		t.Fatal("expired session must not resolve")
	}
}

func TestSessionVaultConcurrentAccessAndDelete(t *testing.T) {
	v := NewSessionVault()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			role := "userA"
			if i%2 == 1 {
				role = "userB"
			}
			_, _ = v.Put(VaultSession{
				TaskID: 1, Role: role, Origin: "https://app.example.com",
				Cookies:   map[string]string{"sid": "v" + string(rune('a'+i%26))},
				ExpiresAt: time.Now().Add(time.Hour),
			})
			h := http.Header{}
			_ = v.Apply(1, role, "https://app.example.com/p", h)
			_ = v.Roles(1)
			_ = v.Meta(1)
		}(i)
	}
	wg.Wait()
	if n := len(v.Roles(1)); n != 2 {
		t.Fatalf("roles=%d", n)
	}
	if !v.Delete(1, "userA") {
		t.Fatal("delete userA failed")
	}
	if _, ok := v.Get(1, "userA"); ok {
		t.Fatal("deleted role still present")
	}
	if n := v.DeleteTask(1); n != 1 {
		t.Fatalf("deleted task count=%d", n)
	}
}
