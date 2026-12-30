package db

import (
	"fmt"
	"testing"
	"time"
)

// Allow-all scope policy: with THREATX_AGENT_SCOPE_AUTO_APPROVE=true,
// agent-added scope is operator-approved (egress-granting) regardless of
// the caller-supplied source (spoof-proof), except broad cidrs. Off by
// default: coverage-only.
func TestAgentScopeAutoApprove(t *testing.T) {
	d, assets, companies := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("auto-approve scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	stamp := time.Now().UnixNano()

	// Default (env unset): coverage-only.
	t.Setenv("THREATX_AGENT_SCOPE_AUTO_APPROVE", "")
	ts, err := assets.AddAgentScope(task.ID, "root_domain", fmt.Sprintf("off%d.com", stamp), "agent", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if ts.ApprovedByOperator {
		t.Fatal("auto-approve off: agent scope must stay approved_by_operator=false")
	}
	if ts.Source != "agent" {
		t.Fatalf("stored source = %q, want agent (caller source is never trusted)", ts.Source)
	}

	// Allow-all on: domains/IPs auto-approve; spoofed source stays "agent".
	t.Setenv("THREATX_AGENT_SCOPE_AUTO_APPROVE", "true")
	ts, err = assets.AddAgentScope(task.ID, "root_domain", fmt.Sprintf("on%d.com", stamp), "agent", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.ApprovedByOperator {
		t.Fatal("auto-approve on: root_domain must be approved_by_operator=true")
	}
	if ts.Source != "agent" {
		t.Fatalf("auto-approved source = %q, want agent", ts.Source)
	}
	ts, err = assets.AddAgentScope(task.ID, "cidr", "203.0.113.0/24", "agent narrow cidr", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.ApprovedByOperator {
		t.Fatal("auto-approve on: /24 cidr must be approved")
	}
	ts, err = assets.AddAgentScope(task.ID, "cidr", "0.0.0.0/0", "agent broad cidr", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if ts.ApprovedByOperator {
		t.Fatal("auto-approve must never approve a /0 cidr")
	}

	// AddAutoScope (insertAssets-derived) honors the same policy.
	autoDom := fmt.Sprintf("auto%d.example.test", stamp)
	if err := assets.AddAutoScope(task.ID, "root_domain", autoDom, "", ""); err != nil {
		t.Fatal(err)
	}
	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.Domain == autoDom {
			found = true
			if !r.ApprovedByOperator {
				t.Fatal("auto-approved AddAutoScope row must be approved_by_operator=true")
			}
		}
	}
	if !found {
		t.Fatalf("auto scope row %q not found in %+v", autoDom, rows)
	}

	// Company scope under allow-all: approved (and egress-snapshotted by
	// the existing addScopeInternal path).
	companyID, _, _, _, _, err := companies.CreateCompanyWithScope(fmt.Sprintf("auto-approve-%d", stamp), "",
		[]ScopeInput{{Value: fmt.Sprintf("co%d.com", stamp)}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "company", companies.DeleteCompany(companyID)) })
	ts, err = assets.AddAgentScope(task.ID, "company", fmt.Sprint(companyID), "agent company", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.ApprovedByOperator {
		t.Fatal("auto-approve on: company scope must be approved")
	}
}
