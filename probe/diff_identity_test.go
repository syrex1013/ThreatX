package probe

import (
	"context"
	"strings"
	"testing"
)

func TestDiffIdentityVerdicts(t *testing.T) {
	base := DiffIdentityInput{Method: "GET", URL: "https://app.example.com/api/orders/42", Roles: []string{"userA", "userB", "unauth"}, ObjectOwnerRole: "userA"}
	// IDOR: userB gets the same owner object.
	res := DiffIdentity(context.Background(), func(_ context.Context, role string, _ IdentityReplayRequest) (IdentityRoleResponse, error) {
		switch role {
		case "userA", "userB":
			return IdentityRoleResponse{Status: 200, Body: `{"id":42,"email":"alice@example.com","balance":100,"request_id":"abc"}`}, nil
		default:
			return IdentityRoleResponse{Status: 401, Body: `{"error":"unauthorized"}`}, nil
		}
	}, base)
	if res.Verdict != "likely_idor_bola" {
		t.Fatalf("want idor, got %s (%s)", res.Verdict, res.Reason)
	}
	if len(res.SensitiveFieldOverlap["userB"]) == 0 {
		t.Fatalf("expected sensitive overlap: %+v", res)
	}
	// Missing auth: unauth gets owner data.
	res = DiffIdentity(context.Background(), func(_ context.Context, role string, _ IdentityReplayRequest) (IdentityRoleResponse, error) {
		return IdentityRoleResponse{Status: 200, Body: `{"id":42,"email":"alice@example.com"}`}, nil
	}, base)
	if res.Verdict != "likely_missing_auth" {
		t.Fatalf("want missing auth, got %s (%s)", res.Verdict, res.Reason)
	}
	// Privilege escalation: non-admin accesses owner-admin resource.
	adminBase := DiffIdentityInput{Method: "GET", URL: "https://app.example.com/admin/users", Roles: []string{"admin", "userA", "unauth"}, ObjectOwnerRole: "admin"}
	res = DiffIdentity(context.Background(), func(_ context.Context, role string, _ IdentityReplayRequest) (IdentityRoleResponse, error) {
		switch role {
		case "admin", "userA":
			return IdentityRoleResponse{Status: 200, Body: `{"id":1,"email":"root@example.com","role":"admin"}`}, nil
		default:
			return IdentityRoleResponse{Status: 403, Body: "denied"}, nil
		}
	}, adminBase)
	if res.Verdict != "likely_priv_esc" {
		t.Fatalf("want priv esc, got %s (%s)", res.Verdict, res.Reason)
	}
	// Properly isolated.
	res = DiffIdentity(context.Background(), func(_ context.Context, role string, _ IdentityReplayRequest) (IdentityRoleResponse, error) {
		if role == "userA" {
			return IdentityRoleResponse{Status: 200, Body: `{"id":42,"email":"alice@example.com"}`}, nil
		}
		return IdentityRoleResponse{Status: 403, Body: "denied"}, nil
	}, base)
	if res.Verdict != "properly_isolated" {
		t.Fatalf("want isolated, got %s (%s)", res.Verdict, res.Reason)
	}
	// Inconclusive when one role errors.
	res = DiffIdentity(context.Background(), func(_ context.Context, role string, _ IdentityReplayRequest) (IdentityRoleResponse, error) {
		if role == "userB" {
			return IdentityRoleResponse{}, context.DeadlineExceeded
		}
		return IdentityRoleResponse{Status: 200, Body: `{"id":42,"email":"alice@example.com"}`}, nil
	}, base)
	if res.Verdict == "likely_idor_bola" && !strings.Contains(res.Reason, "userB") {
		t.Fatalf("unexpected verdict %s (%s)", res.Verdict, res.Reason)
	}
}

func TestNormalizeVolatileBody(t *testing.T) {
	a := NormalizeVolatileBody(`{"id":1,"ts":"2025-01-01T10:00:00Z","request_id":"abc","nonce":"n1"}`)
	b := NormalizeVolatileBody(`{"id":1,"ts":"2025-02-02T11:00:00Z","request_id":"xyz","nonce":"n2"}`)
	if a != b {
		t.Fatalf("volatile fields not normalized:\n%s\n%s", a, b)
	}
}
