package egress

import (
	"strings"
	"testing"
)

func TestParseClashAndRedaction(t *testing.T) {
	sub := `proxies:
  - name: "p1"
    type: http
    server: 127.0.0.1
    port: 8080
    username: u
    password: supersecret
  - {name: p2, type: socks5, server: 10.0.0.2, port: 1080}
`
	entries, err := ParseClashSubscription([]byte(sub))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("want 2, got %d", len(entries))
	}
	plan := &TaskRoutePlan{TaskID: 1, ScopeTaskID: 1, Mode: "proxy", Pool: entries}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	red := plan.Redacted()
	b := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(stringFromMap(red), "\n", "")))
	if strings.Contains(b, "supersecret") {
		t.Fatalf("password leaked in redacted plan: %v", red)
	}
	if _, err := ParseClashSubscription([]byte("proxies:\n  - name: x\n    type: vless\n    server: h\n    port: 1\n")); err == nil {
		t.Fatal("expected unsupported scheme rejection")
	}
	if _, err := ParseClashSubscription([]byte("proxies: []\n")); err == nil {
		t.Fatal("expected empty rejection")
	}
	if _, err := ParseSSHJumpChain("bob@10.0.0.1:2222"); err != nil {
		t.Fatal(err)
	}
}

func stringFromMap(m map[string]any) string {
	var sb strings.Builder
	for k, v := range m {
		sb.WriteString(k)
		sb.WriteString(":")
		switch x := v.(type) {
		case []map[string]any:
			for _, e := range x {
				for kk, vv := range e {
					sb.WriteString(kk)
					sb.WriteString("=")
					sb.WriteString(strings.TrimSpace(toString(vv)))
				}
			}
		default:
			sb.WriteString(toString(v))
		}
	}
	return sb.String()
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestScopeDenialAndFailover(t *testing.T) {
	plan := &TaskRoutePlan{TaskID: 1, ScopeTaskID: 2, Mode: "proxy"}
	if err := plan.Validate(); err == nil {
		t.Fatal("mismatched scope task must fail closed")
	}
	p := &TaskRoutePlan{TaskID: 1, Pool: []ProxyEntry{{ID: "a", Scheme: "http", Host: "h", Port: 1, Healthy: true}, {ID: "b", Scheme: "http", Host: "h", Port: 2, Healthy: true}}}
	if e := p.Pick(); e == nil || e.ID != "a" {
		t.Fatalf("expected a, got %+v", e)
	}
	for i := 0; i < 3; i++ {
		p.Report("a", false)
	}
	if p.Pick().ID != "b" {
		t.Fatal("expected rotation to b")
	}
	p.Report("b", false)
	p.Report("b", false)
	p.Report("b", false)
	if p.Pick() != nil {
		t.Fatal("expected fail-closed nil")
	}
}
