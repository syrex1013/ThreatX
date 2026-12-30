package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
)

func TestEgressPlanPersistsAndRoutesImpersonateTraffic(t *testing.T) {
	// This fixture intentionally routes a loopback request through a local proxy.
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("egress-route", "egress.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "egress-routed")
	}))
	defer target.Close()

	var tunnels atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		tunnels.Add(1)
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			up.Close()
			return
		}
		client, rw, err := hj.Hijack()
		if err != nil {
			up.Close()
			return
		}
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer client.Close()
			defer up.Close()
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(up, rw.Reader)
				close(done)
			}()
			_, _ = io.Copy(client, up)
			<-done
		}()
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	tsx := NewToolSet(d.Exploration(task.ExplorationID), "worker-egress")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())
	clash := fmt.Sprintf("proxies:\n  - name: p1\n    type: http\n    server: %s\n    port: %d\n    username: u\n    password: s3cret", host, port)
	in, _ := json.Marshal(map[string]any{"clash": clash})
	res, err := tsx.egressPlanTool().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("egress_plan err=%v result=%s", err, res.Flatten())
	}
	if text := res.Flatten(); strings.Contains(text, "s3cret") {
		t.Fatalf("egress_plan leaked secret: %s", text)
	}
	rec, err := d.Assets().GetTaskEgressRoute(task.ID)
	if err != nil || rec == nil || len(rec.Plan) == 0 {
		t.Fatalf("plan not persisted: rec=%+v err=%v", rec, err)
	}

	tool := tsx.httpImpersonateTool()
	req, _ := json.Marshal(map[string]any{"url": target.URL, "impersonate": "chrome131", "timeout_s": 20})
	res, err = tool.Call(context.Background(), req, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("http_impersonate err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "egress-routed") {
		t.Fatalf("unexpected body: %s", res.Flatten())
	}
	if tunnels.Load() == 0 {
		t.Fatal("persisted proxy route was not used by http_impersonate")
	}
	before := tunnels.Load()
	req, _ = json.Marshal(map[string]any{"url": target.URL})
	res, err = tsx.wafProbe().Call(context.Background(), req, nil)
	if err != nil || res.IsError {
		t.Fatalf("waf_probe err=%v result=%s", err, res.Flatten())
	}
	if tunnels.Load() <= before {
		t.Fatal("persisted proxy route was not used by probeHTTPClient")
	}
	tsx.CloseEgressProxies()
	res, err = tsx.egressPlanTool().Call(context.Background(), []byte(`{"action":"status"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"configured":true`) {
		t.Fatalf("egress status err=%v result=%s", err, res.Flatten())
	}
	res, err = tsx.egressPlanTool().Call(context.Background(), []byte(`{"action":"clear"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("egress clear err=%v result=%s", err, res.Flatten())
	}
	if rec, _ := d.Assets().GetTaskEgressRoute(task.ID); rec != nil {
		t.Fatalf("route not cleared: %+v", rec)
	}
}
