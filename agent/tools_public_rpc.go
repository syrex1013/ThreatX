package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/probe"
)

// publicRpcTool calls fixed read-only public chain RPC endpoints from the panel,
// bypassing the worker egress allowlist (same model as recon_lookup).
func (t *ToolSet) publicRpcTool() actool.CoreTool {
	ids := make([]string, 0, len(probe.ListPublicRPCProviders()))
	for _, p := range probe.ListPublicRPCProviders() {
		ids = append(ids, p.ID)
	}
	return readTool("public_rpc",
		"Read-only JSON-RPC on fixed public chain endpoints (bypasses worker egress CONNECT 403 — not task target traffic). action=list shows providers; action=call runs one read-only method (eth_*/net_*/web3_* only). Use to cross-verify on-chain balances or chain id against an exposed node without widening task scope. For shell curls to extra RPC hosts, operator may set THREATX_SANDBOX_EGRESS_EXTRA_DOMAINS on the panel.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"list", "call"}, "description": "list providers or call one method"},
			"provider": map[string]any{"type": "string", "enum": ids, "description": "provider id from action=list"},
			"method":   str("JSON-RPC method, e.g. eth_getBalance"),
			"params":   map[string]any{"type": "array", "description": "optional JSON array of RPC params (default [])"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action   string          `json:"action"`
				Provider string          `json:"provider"`
				Method   string          `json:"method"`
				Params   json.RawMessage `json:"params"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch a.Action {
			case "", "list":
				return jsonResult(map[string]any{"providers": probe.ListPublicRPCProviders()})
			case "call":
				if a.Provider == "" || a.Method == "" {
					return actool.Errorf("provider and method are required for action=call"), nil
				}
				res, err := probe.PublicRPCCall(ctx, reconHTTPClient(), a.Provider, a.Method, a.Params)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"provider": a.Provider, "method": a.Method, "result": json.RawMessage(res)})
			default:
				return actool.Errorf("unknown action \"" + a.Action + "\" (use list or call)"), nil
			}
		})
}
