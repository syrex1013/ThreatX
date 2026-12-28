package guard

import (
	"testing"
	"time"
)

func TestCooldownWAFBanPausesUntilExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	g := NewCooldownGuard(DefaultCooldownPolicy(), func() time.Time { return now })
	if blocked, _, _ := g.Check(1, "target.test"); blocked {
		t.Fatal("fresh guard blocked")
	}
	for i := range 2 {
		if g.RecordWAF(1, "target.test", 429, "") {
			t.Fatalf("blocked too early at %d", i+1)
		}
	}
	if !g.RecordWAF(1, "target.test", 429, "") {
		t.Fatal("third WAF response did not enter cooldown")
	}
	if blocked, _, _ := g.Check(1, "target.test"); !blocked {
		t.Fatal("target not blocked during cooldown")
	}
	// Task isolation: another task is unaffected.
	if blocked, _, _ := g.Check(2, "target.test"); blocked {
		t.Fatal("cooldown leaked across tasks")
	}
	now = now.Add(61 * time.Second)
	if blocked, _, _ := g.Check(1, "target.test"); blocked {
		t.Fatal("cooldown did not expire")
	}
}

func TestCooldownLoginLockoutAndReset(t *testing.T) {
	now := time.Unix(2000, 0)
	g := NewCooldownGuard(DefaultCooldownPolicy(), func() time.Time { return now })
	for range 4 {
		g.RecordLogin(1, "login.test", false, 401, "")
	}
	if g.RecordLogin(1, "login.test", false, 403, "") != true {
		t.Fatal("fifth failure did not lock out")
	}
	if blocked, _, _ := g.Check(1, "login.test"); !blocked {
		t.Fatal("not blocked after lockout")
	}
	now = now.Add(121 * time.Second)
	if blocked, _, _ := g.Check(1, "login.test"); blocked {
		t.Fatal("lockout did not expire")
	}
	g.RecordLogin(1, "login.test", false, 401, "")
	g.RecordLogin(1, "login.test", true, 200, "")
	if g.RecordLogin(1, "login.test", false, 403, "") {
		t.Fatal("success did not reset consecutive failures")
	}
}

func TestCooldownLockoutMarker(t *testing.T) {
	g := NewCooldownGuard(DefaultCooldownPolicy(), func() time.Time { return time.Unix(3000, 0) })
	if !g.RecordLogin(1, "t", false, 200, "Your account locked, try again later") {
		t.Fatal("lockout marker did not count")
	}
	if !g.RecordWAF(1, "t2", 200, "too many attempts") {
		t.Fatal("lockout marker on WAF path did not count")
	}
}
