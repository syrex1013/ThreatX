package egress

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProxyEntry is one outbound proxy in a per-task pool. Password is never
// serialized by Redacted.
type ProxyEntry struct {
	ID       string    `json:"id"`
	Scheme   string    `json:"scheme"` // http, https, socks5
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Username string    `json:"username,omitempty"`
	Password string    `json:"-"`
	Failures int       `json:"failures"`
	Healthy  bool      `json:"healthy"`
	LastUsed time.Time `json:"last_used,omitempty"`
}

// URI returns the dial URL including credentials (for the dialer only).
func (p ProxyEntry) URI() string {
	u := url.URL{Scheme: p.Scheme, Host: fmt.Sprintf("%s:%d", p.Host, p.Port)}
	if p.Username != "" {
		u.User = url.UserPassword(p.Username, p.Password)
	}
	return u.String()
}

// RedactedURI returns the proxy URL with the password removed.
func (p ProxyEntry) RedactedURI() string {
	u := url.URL{Scheme: p.Scheme, Host: fmt.Sprintf("%s:%d", p.Host, p.Port)}
	if p.Username != "" {
		u.User = url.User(p.Username)
	}
	return u.String()
}

func validScheme(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "http", "https", "socks5", "socks5h":
		return true
	}
	return false
}

// TaskRoutePlan binds a task's proxy pool and optional jump-host chain to a
// frozen scope identifier. Scope binding is never widened here.
type TaskRoutePlan struct {
	TaskID      int64
	ScopeTaskID int64
	Pool        []ProxyEntry
	JumpHosts   []JumpHost
	Mode        string // direct | proxy | tunnel
	rr          int
	mu          sync.Mutex
}

// JumpHost describes one SSH jump host hop. Secrets stay out of JSON.
type JumpHost struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Identity string `json:"identity_file,omitempty"`
	Password string `json:"-"`
}

// Validate enforces that proxy pools only accept supported schemes and that a
// plan may only target the same frozen scope task.
func (p *TaskRoutePlan) Validate() error {
	if p.TaskID <= 0 {
		return errors.New("egress: task id required")
	}
	if p.ScopeTaskID != 0 && p.ScopeTaskID != p.TaskID {
		return fmt.Errorf("egress: route plan scope task %d does not match task %d", p.ScopeTaskID, p.TaskID)
	}
	for i := range p.Pool {
		e := &p.Pool[i]
		if !validScheme(e.Scheme) {
			return fmt.Errorf("egress: unsupported proxy scheme %q", e.Scheme)
		}
		if strings.TrimSpace(e.Host) == "" || e.Port <= 0 || e.Port > 65535 {
			return fmt.Errorf("egress: invalid proxy endpoint for %q", e.ID)
		}
		if e.ID == "" {
			e.ID = fmt.Sprintf("%s-%d", e.Scheme, i+1)
		}
	}
	return nil
}

// Pick selects the next healthy proxy using round robin; returns nil when the
// pool is empty or every proxy is down (fail closed).
func (p *TaskRoutePlan) Pick() *ProxyEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.Pool) == 0 {
		return nil
	}
	for i := 0; i < len(p.Pool); i++ {
		idx := (p.rr + i) % len(p.Pool)
		e := &p.Pool[idx]
		if e.Failures == 0 || e.Healthy {
			p.rr = idx + 1
			e.LastUsed = time.Now()
			return e
		}
	}
	return nil
}

// Report marks a proxy failure and rotates away from it after 3 failures.
func (p *TaskRoutePlan) Report(id string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.Pool {
		if p.Pool[i].ID != id {
			continue
		}
		if ok {
			p.Pool[i].Healthy = true
			p.Pool[i].Failures = 0
		} else {
			p.Pool[i].Failures++
			if p.Pool[i].Failures >= 3 {
				p.Pool[i].Healthy = false
			}
		}
	}
}

// Redacted returns a copy safe for logs and API responses.
func (p *TaskRoutePlan) Redacted() map[string]any {
	out := make([]map[string]any, 0, len(p.Pool))
	for _, e := range p.Pool {
		out = append(out, map[string]any{
			"id": e.ID, "uri": e.RedactedURI(), "healthy": e.Healthy, "failures": e.Failures,
		})
	}
	jumps := make([]map[string]any, 0, len(p.JumpHosts))
	for _, j := range p.JumpHosts {
		jumps = append(jumps, map[string]any{"host": j.Host, "port": j.Port, "user": j.User})
	}
	return map[string]any{"task_id": p.TaskID, "mode": p.Mode, "proxies": out, "jump_hosts": jumps}
}

// ParseClashSubscription parses the minimal YAML subset of a Clash/mihomo
// proxy subscription (`proxies:` list of name/type/server/port/username/
// password). Unsupported schemes and malformed entries are rejected.
func ParseClashSubscription(data []byte) ([]ProxyEntry, error) {
	lines := strings.Split(string(data), "\n")
	var entries []ProxyEntry
	var cur *ProxyEntry
	inProxies := false
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inProxies = strings.HasPrefix(trim, "proxies:")
			continue
		}
		if !inProxies {
			continue
		}
		if strings.HasPrefix(trim, "- ") || trim == "-" {
			if cur != nil {
				if err := finishProxy(cur); err != nil {
					return nil, err
				}
				entries = append(entries, *cur)
			}
			cur = &ProxyEntry{Healthy: true}
			rest := strings.TrimSpace(strings.TrimPrefix(trim, "-"))
			if strings.HasPrefix(rest, "{") && strings.HasSuffix(rest, "}") {
				for _, part := range strings.Split(strings.Trim(rest, "{}"), ",") {
					if k, v, ok := splitKV(strings.TrimSpace(part)); ok {
						applyKV(cur, k, v)
					}
				}
				if err := finishProxy(cur); err != nil {
					return nil, err
				}
				entries = append(entries, *cur)
				cur = nil
				continue
			}
			if rest != "" {
				k, v, ok := splitKV(rest)
				if ok {
					applyKV(cur, k, v)
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		if k, v, ok := splitKV(trim); ok {
			applyKV(cur, k, v)
		}
	}
	if cur != nil {
		if err := finishProxy(cur); err != nil {
			return nil, err
		}
		entries = append(entries, *cur)
	}
	if len(entries) == 0 {
		return nil, errors.New("egress: clash subscription has no proxies")
	}
	return entries, nil
}

func splitKV(s string) (string, string, bool) {
	i := strings.Index(s, ":")
	if i <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(s[:i])
	v := strings.Trim(strings.TrimSpace(s[i+1:]), `"'`)
	return k, v, true
}

func applyKV(p *ProxyEntry, k, v string) {
	switch strings.ToLower(k) {
	case "name":
		p.ID = v
	case "type":
		p.Scheme = strings.ToLower(v)
	case "server":
		p.Host = v
	case "port":
		fmt.Sscanf(v, "%d", &p.Port)
	case "username":
		p.Username = v
	case "password":
		p.Password = v
	}
}

func finishProxy(p *ProxyEntry) error {
	// clash names map/reality/grpc/vmess/trojan are not HTTP proxy schemes and
	// are rejected rather than silently misused.
	if !validScheme(p.Scheme) {
		return fmt.Errorf("egress: unsupported clash proxy type %q", p.Scheme)
	}
	if strings.TrimSpace(p.Host) == "" || p.Port <= 0 || p.Port > 65535 {
		return fmt.Errorf("egress: invalid clash proxy %q", p.ID)
	}
	if p.ID == "" {
		p.ID = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return nil
}

// ParseSSHJumpChain parses "user@host:port,user@host2:port" into a hop list.
func ParseSSHJumpChain(spec string) ([]JumpHost, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var out []JumpHost
	for _, hop := range strings.Split(spec, ",") {
		hop = strings.TrimSpace(hop)
		user, hostport := "", hop
		if i := strings.LastIndex(hop, "@"); i >= 0 {
			user, hostport = hop[:i], hop[i+1:]
		}
		host, port := hostport, 22
		if i := strings.LastIndex(hostport, ":"); i >= 0 {
			host = hostport[:i]
			if _, err := fmt.Sscanf(hostport[i+1:], "%d", &port); err != nil || port <= 0 || port > 65535 {
				return nil, fmt.Errorf("egress: invalid jump port in %q", hop)
			}
		}
		if host == "" {
			return nil, fmt.Errorf("egress: invalid jump host %q", hop)
		}
		out = append(out, JumpHost{Host: host, Port: port, User: user})
	}
	return out, nil
}
