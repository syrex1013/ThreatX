package agent

import (
	"errors"
	"net/http"

	"github.com/syrex1013/ThreatX/traffic"
)

// withRoleSession wraps client so every request to the role's origin scope gets
// that role's vault credentials injected in memory. Raw cookies/headers are
// never returned to the agent; a missing/expired role fails the request with a
// concise error.
func withRoleSession(client *http.Client, taskID int64, role string, vault *traffic.SessionVault) *http.Client {
	if client == nil || role == "" || vault == nil {
		return client
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cp := *client
	cp.Transport = &roleSessionTransport{base: base, taskID: taskID, role: role, vault: vault}
	return &cp
}

type roleSessionTransport struct {
	base   http.RoundTripper
	taskID int64
	role   string
	vault  *traffic.SessionVault
}

func (t *roleSessionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return t.base.RoundTrip(req)
	}
	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = http.Header{}
	}
	if !t.vault.Apply(t.taskID, t.role, clone.URL.String(), clone.Header) {
		return nil, errors.New("role " + t.role + " is not available in the session vault for this origin")
	}
	return t.base.RoundTrip(clone)
}

// vaultRoleMetas returns secret-free role metadata for this task.
func (t *ToolSet) vaultRoleMetas() []traffic.VaultSessionMeta {
	if t.sessionVault == nil || t.taskID <= 0 {
		return nil
	}
	return t.sessionVault.Meta(t.taskID)
}

func (t *ToolSet) vaultRoleNames() []string {
	if t.sessionVault == nil || t.taskID <= 0 {
		return nil
	}
	return t.sessionVault.Roles(t.taskID)
}
