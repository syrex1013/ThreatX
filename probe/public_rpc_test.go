package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRPCMethodAllowed(t *testing.T) {
	if rpcMethodAllowed("eth_getBalance") != true || rpcMethodAllowed("eth_sendTransaction") != false ||
		rpcMethodAllowed("personal_sign") != false || rpcMethodAllowed("net_version") != true {
		t.Fatal("rpcMethodAllowed mismatch")
	}
}

func TestPublicRPCCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x1"}`))
	}))
	t.Cleanup(srv.Close)

	publicRPCProviders["test_chain"] = srv.URL
	t.Cleanup(func() { delete(publicRPCProviders, "test_chain") })

	res, err := PublicRPCCall(context.Background(), srv.Client(), "test_chain", "eth_chainId", nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(res) != `"0x1"` {
		t.Fatalf("result=%s", res)
	}
	if _, err := PublicRPCCall(context.Background(), srv.Client(), "test_chain", "eth_sendTransaction", nil); err == nil {
		t.Fatal("expected blocked method error")
	}
}

func TestPublicRPCCallJSONError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope"}}`))
	}))
	t.Cleanup(srv.Close)
	publicRPCProviders["err_chain"] = srv.URL
	t.Cleanup(func() { delete(publicRPCProviders, "err_chain") })

	_, err := PublicRPCCall(context.Background(), srv.Client(), "err_chain", "eth_blockNumber", json.RawMessage("[]"))
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("err=%v", err)
	}
}
