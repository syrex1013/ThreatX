package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

// PublicRPCProvider is a fixed read-only JSON-RPC endpoint (no arbitrary URLs).
type PublicRPCProvider struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

var publicRPCProviders = map[string]string{
	"ethereum_mainnet":    "https://eth.llamarpc.com",
	"ethereum_cloudflare": "https://cloudflare-eth.com",
}

// ListPublicRPCProviders returns the provider ids workers may use (sorted so
// tool schemas stay byte-stable across runs — a flaky order here breaks LLM
// prompt caching whenever the tools JSON changes).
func ListPublicRPCProviders() []PublicRPCProvider {
	out := make([]PublicRPCProvider, 0, len(publicRPCProviders))
	for id, url := range publicRPCProviders {
		out = append(out, PublicRPCProvider{ID: id, URL: url})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func rpcMethodAllowed(method string) bool {
	m := strings.ToLower(strings.TrimSpace(method))
	if m == "" {
		return false
	}
	blocked := []string{"personal_", "admin_", "miner_", "debug_", "trace_", "txpool_"}
	for _, p := range blocked {
		if strings.HasPrefix(m, p) {
			return false
		}
	}
	switch m {
	case "eth_sendtransaction", "eth_sendrawtransaction", "eth_sign", "eth_signtransaction":
		return false
	}
	return strings.HasPrefix(m, "eth_") || strings.HasPrefix(m, "web3_") ||
		m == "net_version" || m == "net_listening" || m == "net_peerCount"
}

// PublicRPCCall performs one JSON-RPC request on a fixed public provider.
func PublicRPCCall(ctx context.Context, client *http.Client, providerID, method string, params json.RawMessage) (json.RawMessage, error) {
	providerID = strings.TrimSpace(providerID)
	endpoint, ok := publicRPCProviders[providerID]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q (use action=list)", providerID)
	}
	method = strings.TrimSpace(method)
	if !rpcMethodAllowed(method) {
		return nil, fmt.Errorf("method %q is not allowed on public_rpc (read-only eth/net/web3 only)", method)
	}
	if client == nil {
		client = http.DefaultClient
	}
	if params == nil {
		params = json.RawMessage("[]")
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("public RPC HTTP %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC response: %w", err)
	}
	if envelope.Error != nil {
		return nil, fmt.Errorf("JSON-RPC error %d: %s", envelope.Error.Code, envelope.Error.Message)
	}
	if envelope.Result == nil {
		return json.RawMessage("null"), nil
	}
	return envelope.Result, nil
}
