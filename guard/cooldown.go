package guard

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Cooldown kinds.
const (
	KindWAFBan         = "waf_ban"
	KindLoginLockout   = "login_lockout"
)

// CooldownPolicy holds the thresholds for entering a pause and how long it lasts.
type CooldownPolicy struct {
	WAFThreshold       int           // consecutive WAF responses before pausing
	WAFCool           time.Duration // pause length after a WAF ban
	LoginThreshold     int           // consecutive 401/403 login failures before pausing
	LoginCool          time.Duration // pause length after a login lockout
	WAFStatuses        map[int]bool  // statuses treated as WAF blocks (default 403, 429)
	LockoutMarkers     []string      // body substrings marking a lockout page
}

// DefaultCooldownPolicy returns sane defaults.
func DefaultCooldownPolicy() CooldownPolicy {
	return CooldownPolicy{
		WAFThreshold:   3,
		WAFCool:        60 * time.Second,
		LoginThreshold: 5,
		LoginCool:      120 * time.Second,
		WAFStatuses:    map[int]bool{403: true, 429: true},
		LockoutMarkers: []string{"account locked", "too many attempts", "try again later", "locked out"},
	}
}

// cooldownEntry is one (task,target,kind) state.
type cooldownEntry struct {
	until       time.Time
	reason      string
	consecutive int
}

// CooldownGuard is the in-memory policy state with an injectable clock. The
// persistence store (db target_cooldowns) is written by callers that need it to
// survive restart; the guard itself is deterministic and testable.
type CooldownGuard struct {
	mu     sync.Mutex
	policy CooldownPolicy
	now    func() time.Time
	states map[string]*cooldownEntry
}

func cooldownKey(taskID int64, target, kind string) string {
	return fmt.Sprintf("%d|%s|%s", taskID, strings.ToLower(strings.TrimSpace(target)), kind)
}

// NewCooldownGuard builds a guard with the given policy and clock (nil = time.Now).
func NewCooldownGuard(p CooldownPolicy, now func() time.Time) *CooldownGuard {
	if now == nil {
		now = time.Now
	}
	if p.WAFThreshold <= 0 {
		p = DefaultCooldownPolicy()
	}
	if p.WAFStatuses == nil {
		p.WAFStatuses = map[int]bool{403: true, 429: true}
	}
	return &CooldownGuard{policy: p, now: now, states: map[string]*cooldownEntry{}}
}

// Check reports whether active targeting is currently blocked for the target,
// returning the pause deadline and reason.
func (g *CooldownGuard) Check(taskID int64, target string) (blocked bool, until time.Time, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for _, kind := range []string{KindWAFBan, KindLoginLockout} {
		e := g.states[cooldownKey(taskID, target, kind)]
		if e == nil {
			continue
		}
		if now.Before(e.until) {
			return true, e.until, e.reason
		}
	}
	return false, time.Time{}, ""
}

// RecordWAF records one response status/body observed against target and
// returns whether a cooldown was entered. A non-WAF response resets the count;
// an explicit lockout marker enters cooldown immediately (the server already
// said we are locked out). An already-active cooldown is never re-extended.
func (g *CooldownGuard) RecordWAF(taskID int64, target string, status int, body string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := cooldownKey(taskID, target, KindWAFBan)
	e := g.states[key]
	if e == nil {
		e = &cooldownEntry{}
		g.states[key] = e
	}
	if !e.until.IsZero() {
		if g.now().Before(e.until) {
			return false
		}
		e.until = time.Time{}
		e.consecutive = 0
	}
	if containsAny(body, g.policy.LockoutMarkers) {
		e.consecutive = g.policy.WAFThreshold
		e.until = g.now().Add(g.policy.WAFCool)
		e.reason = "waf block: lockout marker in response"
		return true
	}
	if !g.policy.WAFStatuses[status] {
		e.consecutive = 0
		return false
	}
	e.consecutive++
	if e.consecutive >= g.policy.WAFThreshold {
		e.until = g.now().Add(g.policy.WAFCool)
		e.reason = fmt.Sprintf("waf block: %d consecutive %d responses", e.consecutive, status)
		return true
	}
	return false
}

// RecordLogin records one login attempt result, entering a lockout cooldown
// after enough consecutive failures or immediately on an explicit lockout
// marker. A success resets the count.
func (g *CooldownGuard) RecordLogin(taskID int64, target string, success bool, status int, body string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := cooldownKey(taskID, target, KindLoginLockout)
	e := g.states[key]
	if e == nil {
		e = &cooldownEntry{}
		g.states[key] = e
	}
	if success {
		e.consecutive = 0
		e.until = time.Time{}
		return false
	}
	if !e.until.IsZero() {
		if g.now().Before(e.until) {
			return false
		}
		e.until = time.Time{}
		e.consecutive = 0
	}
	if containsAny(body, g.policy.LockoutMarkers) {
		e.consecutive = g.policy.LoginThreshold
		e.until = g.now().Add(g.policy.LoginCool)
		e.reason = "login lockout: marker in response"
		return true
	}
	if status != 401 && status != 403 {
		return false
	}
	e.consecutive++
	if e.consecutive >= g.policy.LoginThreshold {
		e.until = g.now().Add(g.policy.LoginCool)
		e.reason = fmt.Sprintf("login lockout: %d consecutive failures", e.consecutive)
		return true
	}
	return false
}

func containsAny(body string, markers []string) bool {
	lower := strings.ToLower(body)
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}
