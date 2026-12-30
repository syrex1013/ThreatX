package a2a

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mockPeer is a minimal A2A peer speaking both v1.0 (wrapped, TASK_STATE_*)
// and 0.3 (flat, kind, kebab) depending on the A2A-Version header.
func mockPeer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	taskJSON := func(id, state string) string {
		return fmt.Sprintf(`{"id":"%s","contextId":"ctx1","status":{"state":%q}}`, id, state)
	}
	mux.HandleFunc("GET /.well-known/agent-card.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"name":"Mock","description":"mock peer","supportedInterfaces":[{"url":%q,"protocolBinding":"JSONRPC","protocolVersion":"1.0"}],"version":"1.0.0","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"echo","name":"echo"}]}`, srv.URL+"/rpc")
	})
	mux.HandleFunc("POST /rpc", func(w http.ResponseWriter, r *http.Request) {
		v1 := r.Header.Get("A2A-Version") != "0.3"
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		write := func(result string) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
		}
		switch req.Method {
		case "SendMessage", "message/send":
			if v1 {
				write(`{"task":` + taskJSON("t1", "TASK_STATE_WORKING") + `}`)
			} else {
				write(`{"id":"t1","contextId":"ctx1","kind":"task","status":{"state":"working"}}`)
			}
		case "GetTask", "tasks/get":
			if v1 {
				write(`{"task":{"id":"t1","contextId":"ctx1","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"a1","parts":[{"text":"done-result"}]}]}}`)
			} else {
				write(`{"id":"t1","contextId":"ctx1","kind":"task","status":{"state":"completed"}}`)
			}
		case "CancelTask", "tasks/cancel":
			if v1 {
				write(`{"task":` + taskJSON("t1", "TASK_STATE_CANCELED") + `}`)
			} else {
				write(`{"id":"t1","contextId":"ctx1","kind":"task","status":{"state":"canceled"}}`)
			}
		case "SendStreamingMessage", "message/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			ev := func(result string) {
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":%s}\n\n", req.ID, result)
				fl.Flush()
			}
			if v1 {
				ev(`{"task":` + taskJSON("t1", "TASK_STATE_WORKING") + `}`)
				ev(`{"statusUpdate":{"taskId":"t1","contextId":"ctx1","status":{"state":"TASK_STATE_WORKING","message":{"messageId":"m1","role":"ROLE_AGENT","parts":[{"text":"halfway"}]}}}}`)
				ev(`{"artifactUpdate":{"taskId":"t1","contextId":"ctx1","artifact":{"artifactId":"a1","parts":[{"text":"final-text"}]},"lastChunk":true}}`)
				ev(`{"statusUpdate":{"taskId":"t1","contextId":"ctx1","status":{"state":"TASK_STATE_COMPLETED"}}}`)
			} else {
				ev(`{"id":"t1","contextId":"ctx1","kind":"task","status":{"state":"working"}}`)
				ev(`{"kind":"status-update","taskId":"t1","contextId":"ctx1","status":{"state":"working","message":{"messageId":"m1","role":"agent","kind":"message","parts":[{"kind":"text","text":"halfway"}]}},"final":false}`)
				ev(`{"kind":"artifact-update","taskId":"t1","contextId":"ctx1","artifact":{"artifactId":"a1","parts":[{"kind":"text","text":"final-text"}]},"lastChunk":true}`)
				ev(`{"kind":"status-update","taskId":"t1","contextId":"ctx1","status":{"state":"completed"},"final":true}`)
			}
		default:
			w.WriteHeader(400)
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"error":{"code":-32601,"message":"method not found"}}`)
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestClientDiscoverSendGetCancel(t *testing.T) {
	srv := mockPeer(t)
	ctx := context.Background()
	cl, err := Discover(ctx, srv.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cl.Card == nil || cl.Card.Name != "Mock" {
		t.Fatalf("card = %+v", cl.Card)
	}
	if cl.RPCURL != srv.URL+"/rpc" {
		t.Fatalf("rpc url = %q", cl.RPCURL)
	}
	task, err := cl.Send(ctx, Message{ID: "m1", Role: "user", Parts: []Part{{Text: "hello"}}})
	if err != nil {
		t.Fatal(err)
	}
	if task.ID != "t1" || task.Status.State != StateWorking {
		t.Fatalf("send task = %+v", task)
	}
	task, err = cl.Get(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if task.Status.State != StateCompleted || len(task.Artifacts) != 1 || MessageText(task.Artifacts[0].Part) != "done-result" {
		t.Fatalf("get task = %+v", task)
	}
	task, err = cl.Cancel(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if task.Status.State != StateCanceled {
		t.Fatalf("cancel task = %+v", task)
	}
}

func TestClientStreamingV1And03(t *testing.T) {
	srv := mockPeer(t)
	ctx := context.Background()
	for _, version := range []string{Version1, Version03} {
		cl := &Client{RPCURL: srv.URL + "/rpc", Version: version, HTTP: http.DefaultClient}
		var kinds []string
		var texts []string
		final := false
		err := cl.SendStreaming(ctx, Message{ID: "m1", Role: "user", Parts: []Part{{Text: "go"}}}, func(ev StreamEvent) error {
			kinds = append(kinds, ev.Kind)
			if ev.Text != "" {
				texts = append(texts, ev.Text)
			}
			if ev.Final {
				final = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s stream: %v", version, err)
		}
		if !final {
			t.Fatalf("%s: no final event in %v", version, kinds)
		}
		joined := strings.Join(kinds, ",")
		if joined != "task,status,artifact,status" {
			t.Fatalf("%s kinds = %s", version, joined)
		}
		if !strings.Contains(strings.Join(texts, "|"), "final-text") {
			t.Fatalf("%s texts = %v", version, texts)
		}
	}
}

func TestRenderTaskVersions(t *testing.T) {
	v := TaskView{ID: "a1", ThreatXID: "7", ContextID: "c1", Prompt: "do it", State: StateCompleted, Summary: "finished"}
	v1 := RenderTask(v, Version1)
	if v1["kind"] != nil {
		t.Fatalf("v1 must not carry kind: %v", v1)
	}
	st := v1["status"].(map[string]any)
	if st["state"] != "TASK_STATE_COMPLETED" {
		t.Fatalf("v1 state = %v", st["state"])
	}
	v03 := RenderTask(v, Version03)
	if v03["kind"] != "task" {
		t.Fatalf("0.3 kind missing: %v", v03)
	}
	st03 := v03["status"].(map[string]any)
	if st03["state"] != "completed" {
		t.Fatalf("0.3 state = %v", st03["state"])
	}
}
