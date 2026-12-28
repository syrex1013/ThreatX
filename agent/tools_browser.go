package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// SetBrowserCapture wires the server's per-task browser capture proxy manager.
func (t *ToolSet) SetBrowserCapture(start func(taskID int64) (string, error), stop func(taskID int64) error) {
	t.browserCaptureStart = start
	t.browserCaptureStop = stop
}

func (w *Worker) SetBrowserCapture(start func(taskID int64) (string, error), stop func(taskID int64) error) {
	w.browserCaptureStart, w.browserCaptureStop = start, stop
}

func (p *Planner) SetBrowserCapture(start func(taskID int64) (string, error), stop func(taskID int64) error) {
	p.browserCaptureStart, p.browserCaptureStop = start, stop
}

func (m *MainAgent) SetBrowserCapture(start func(taskID int64) (string, error), stop func(taskID int64) error) {
	m.browserCaptureStart, m.browserCaptureStop = start, stop
}

func (t *ToolSet) browserCaptureTool() actool.CoreTool {
	return writeTool("browser_capture",
		"Control the task-scoped headless browser traffic capture proxy. Actions: start starts (or returns) a loopback HTTP proxy and records its binding; use its proxy_url as HTTP_PROXY/HTTPS_PROXY for a browser session so captured exchanges are stored in task traffic. stop stops the proxy and removes its binding. status lists the active binding.",
		obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"start", "stop", "status"}, "description": "capture action"},
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action string `json:"action"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			if action == "" {
				action = "start"
			}
			if t.taskID <= 0 && action != "status" {
				return actool.Errorf("browser_capture requires a task context"), nil
			}
			switch action {
			case "status":
				if t.taskID <= 0 || t.as == nil {
					return jsonResult(map[string]any{"active": false, "available": t.browserCaptureStart != nil})
				}
				b, err := t.as.LatestTaskProxyBinding(t.taskID, "browser_capture")
				if err != nil || b == nil {
					return jsonResult(map[string]any{"active": false, "available": t.browserCaptureStart != nil})
				}
				return jsonResult(map[string]any{
					"active": true, "available": true, "proxy_addr": b.LoopbackAddr,
					"proxy_url": "http://" + b.LoopbackAddr,
				})
			case "start":
				if t.browserCaptureStart == nil {
					return actool.Errorf("browser capture is unavailable in this context"), nil
				}
				addr, err := t.browserCaptureStart(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"task_id": t.taskID, "proxy_addr": addr, "proxy_url": "http://" + addr,
					"mode":  "browser_capture",
					"usage": "Set HTTP_PROXY and HTTPS_PROXY to proxy_url for the browser session; exchanges are stored in task traffic.",
				})
			case "stop":
				if t.browserCaptureStop == nil {
					return actool.Errorf("browser capture is unavailable in this context"), nil
				}
				if err := t.browserCaptureStop(t.taskID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"stopped": true})
			default:
				return actool.Errorf("unknown action " + action + " (use start|stop|status)"), nil
			}
		})
}
