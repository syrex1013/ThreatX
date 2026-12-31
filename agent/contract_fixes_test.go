package agent

import (
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestMemorySearchAcceptsQAlias(t *testing.T) {
	ts := NewToolSet(guardTaskStore(t), "worker")
	res, err := ts.memorySearchTool().Call(t.Context(), json.RawMessage(`{"q":"dead host nxdomain"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("memory_search with q alias: err=%v res=%s", err, res.Flatten())
	}
}

func TestHTTPImpersonateHeadersString(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	var tool actool.CoreTool
	for _, tl := range append(ts.WorkerTools(), ts.ModeTools()...) {
		if tl.Name() == "http_impersonate" {
			tool = tl
			break
		}
	}
	if tool == nil {
		t.Fatal("http_impersonate missing")
	}
	// Schema must allow string headers (handler already unmarshals).
	schema := tool.InputSchema()
	props, _ := schema["properties"].(map[string]any)
	h, _ := props["headers"].(map[string]any)
	if _, ok := h["oneOf"]; !ok {
		t.Fatalf("headers schema missing oneOf: %#v", h)
	}
}

func TestCachePrefixDefaultOn(t *testing.T) {
	t.Setenv(CachePrefixEnv, "")
	if !cachePrefixEnabled() {
		t.Fatal("cache prefix should default on")
	}
	t.Setenv(CachePrefixEnv, "0")
	if cachePrefixEnabled() {
		t.Fatal("cache prefix should opt out with THREATX_CACHE_PREFIX=0")
	}
}

func TestWorkerSystemStaticStableAcrossNow(t *testing.T) {
	a, _ := workerSystemParts("", "", "/data", "/data/tasks/1/i1")
	b, _ := workerSystemParts("", "", "/data", "/data/tasks/1/i2")
	if a != b {
		t.Fatal("static worker prefix should not depend on run dir")
	}
}
