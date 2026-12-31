package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	actool "github.com/Autumn-27/norma/tool"
	"google.golang.org/protobuf/proto"

	"github.com/syrex1013/ThreatX/sliver"
)

// sliverC2Tool exposes the Sliver C2 team server to workers: inspect beacons and
// sessions, task a command, build an implant/beacon, and manage HTTP listeners.
// Every call dials using the operator config path (THREATX_SLIVER_CONFIG); a
// missing config surfaces as a readable tool error, never a panic.
func (t *ToolSet) sliverC2Tool() actool.CoreTool {
	return writeTool("sliver_c2",
		"Sliver C2 team server: list beacons/sessions, run a command on a session or beacon, build an implant/beacon, list or start C2 listeners, kill a listener job. "+
			"Actions: status (connection + version), beacons (list beacons), sessions (list interactive sessions), listeners (active jobs), "+
			"task (target + kind session|beacon + command + args), build (name, os, arch, format, c2_url, beacon, interval, jitter), "+
			"listener_http (host, port, domain), kill_job (job_id). Use c2_lab for the lightweight native listener/payload lab.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"status", "beacons", "sessions", "listeners", "task", "build", "listener_http", "kill_job"}, "description": "Sliver operation"},
			"target":   str("session or beacon id (task)"),
			"kind":     str("target kind: session|beacon (task, default session)"),
			"command":  str("command path to execute (task), e.g. /bin/sh or id"),
			"args":     str("command arguments (task), space separated"),
			"name":     str("implant/beacon build name (build)"),
			"os":       str("target OS: linux|windows|darwin (build, default linux)"),
			"arch":     str("target arch: amd64|arm64|386 (build, default amd64)"),
			"format":   str("output format: executable|shared|shellcode|service (build, default executable)"),
			"c2_url":   str("C2 callback URL for the implant, e.g. http://sliver:80 (build)"),
			"beacon":   map[string]any{"type": "boolean", "description": "true = build a beacon (interval/jitter), false = an interactive implant (build, default true)"},
			"interval": intp("beacon check-in interval seconds (build, default 60)"),
			"jitter":   intp("beacon jitter seconds (build, default 0)"),
			"host":     str("listener bind host (listener_http, default 0.0.0.0)"),
			"port":     intp("listener port (listener_http, default 80)"),
			"domain":   str("listener domain (listener_http, optional)"),
			"job_id":   intp("listener job id to stop (kill_job)"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action   string `json:"action"`
				Target   string `json:"target"`
				Kind     string `json:"kind"`
				Command  string `json:"command"`
				Args     string `json:"args"`
				Name     string `json:"name"`
				OS       string `json:"os"`
				Arch     string `json:"arch"`
				Format   string `json:"format"`
				C2URL    string `json:"c2_url"`
				Beacon   *bool  `json:"beacon"`
				Interval int64  `json:"interval"`
				Jitter   int64  `json:"jitter"`
				Host     string `json:"host"`
				Port     int    `json:"port"`
				Domain   string `json:"domain"`
				JobID    int    `json:"job_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			cfg, err := sliver.LoadConfig(sliver.ConfigPath())
			if err != nil {
				return actool.Errorf(fmt.Sprintf("sliver C2 is not configured (operator config: %v)", err)), nil
			}
			callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			client, err := sliver.DialConfig(callCtx, cfg)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("sliver dial failed: %v", err)), nil
			}
			defer client.Close()
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "status":
				ver, verr := client.Version(callCtx)
				if verr != nil {
					return actool.Errorf(fmt.Sprintf("sliver version: %v", verr)), nil
				}
				return jsonResult(map[string]any{"connected": true, "version": ver, "host": cfg.LHost, "port": cfg.LPort})
			case "beacons":
				beacons, berr := client.Beacons(callCtx)
				if berr != nil {
					return actool.Errorf(fmt.Sprintf("list beacons: %v", berr)), nil
				}
				out := make([]map[string]any, 0, len(beacons))
				for _, b := range beacons {
					out = append(out, map[string]any{
						"id": b.GetID(), "name": b.GetName(), "hostname": b.GetHostname(),
						"os": b.GetOS(), "arch": b.GetArch(), "username": b.GetUsername(),
						"remote_address": b.GetRemoteAddress(), "interval": b.GetInterval(),
						"last_checkin": b.GetLastCheckin(), "is_dead": b.GetIsDead(),
					})
				}
				return jsonResult(map[string]any{"beacons": out})
			case "sessions":
				sessions, serr := client.Sessions(callCtx)
				if serr != nil {
					return actool.Errorf(fmt.Sprintf("list sessions: %v", serr)), nil
				}
				out := make([]map[string]any, 0, len(sessions))
				for _, s := range sessions {
					out = append(out, map[string]any{
						"id": s.GetID(), "name": s.GetName(), "hostname": s.GetHostname(),
						"os": s.GetOS(), "arch": s.GetArch(), "username": s.GetUsername(),
						"remote_address": s.GetRemoteAddress(), "last_checkin": s.GetLastCheckin(),
						"is_dead": s.GetIsDead(),
					})
				}
				return jsonResult(map[string]any{"sessions": out})
			case "listeners":
				jobs, jerr := client.Jobs(callCtx)
				if jerr != nil {
					return actool.Errorf(fmt.Sprintf("list listeners: %v", jerr)), nil
				}
				out := make([]map[string]any, 0, len(jobs))
				for _, j := range jobs {
					out = append(out, map[string]any{
						"id": j.GetID(), "name": j.GetName(), "description": j.GetDescription(),
						"protocol": j.GetProtocol(), "port": j.GetPort(), "domains": j.GetDomains(),
					})
				}
				return jsonResult(map[string]any{"jobs": out})
			case "task":
				target := strings.TrimSpace(a.Target)
				cmd := strings.TrimSpace(a.Command)
				if target == "" || cmd == "" {
					return actool.Errorf("target and command are required for action=task"), nil
				}
				kind := strings.ToLower(strings.TrimSpace(a.Kind))
				if kind == "" {
					kind = "session"
				}
				req := &sliverpb.ExecuteReq{Path: cmd, Args: strings.Fields(a.Args), Output: true}
				if kind == "beacon" {
					req.Request = &commonpb.Request{BeaconID: target, Async: true, Timeout: 10}
				} else {
					req.Request = &commonpb.Request{SessionID: target}
				}
				resp, xerr := client.Execute(callCtx, req)
				if xerr != nil {
					return actool.Errorf(fmt.Sprintf("task execute: %v", xerr)), nil
				}
				if kind == "beacon" {
					taskID := ""
					if resp.GetResponse() != nil {
						taskID = resp.GetResponse().GetTaskID()
					}
					return jsonResult(map[string]any{"queued": true, "beacon_id": target, "task_id": taskID})
				}
				out := strings.TrimSpace(string(resp.GetStdout()) + "\n" + string(resp.GetStderr()))
				return jsonResult(map[string]any{"session_id": target, "output": out})
			case "build":
				beacon := true
				if a.Beacon != nil {
					beacon = *a.Beacon
				}
				cfg, cerr := sliver.ImplantConfigFor(sliver.BuildSpec{
					Name: a.Name, OS: a.OS, Arch: a.Arch, Format: a.Format,
					C2URL: a.C2URL, Beacon: beacon, Interval: a.Interval, Jitter: a.Jitter,
				})
				if cerr != nil {
					return actool.Errorf(cerr.Error()), nil
				}
				buildCtx, bcancel := context.WithTimeout(ctx, 90*time.Second)
				defer bcancel()
				res, gerr := client.Generate(buildCtx, &clientpb.GenerateReq{Config: cfg, Name: a.Name})
				if gerr != nil {
					return actool.Errorf(fmt.Sprintf("generate implant: %v", gerr)), nil
				}
				file := res.GetFile()
				if file == nil || len(file.GetData()) == 0 {
					return actool.Errorf("sliver returned an empty artifact"), nil
				}
				return jsonResult(map[string]any{
					"implant_name": res.GetImplantName(),
					"filename":     file.GetName(),
					"size":         len(file.GetData()),
					"beacon":       beacon,
				})
			case "listener_http":
				host := strings.TrimSpace(a.Host)
				if host == "" {
					host = "0.0.0.0"
				}
				port := a.Port
				if port <= 0 {
					port = 80
				}
				job, lerr := client.StartHTTPListener(callCtx, &clientpb.HTTPListenerReq{
					Host: host, Port: uint32(port), Domain: strings.TrimSpace(a.Domain),
				})
				if lerr != nil {
					return actool.Errorf(fmt.Sprintf("start http listener: %v", lerr)), nil
				}
				return jsonResult(map[string]any{"job_id": job.GetJobID(), "type": job.GetType()})
			case "kill_job":
				if a.JobID <= 0 {
					return actool.Errorf("job_id is required for action=kill_job"), nil
				}
				if kerr := client.KillJob(callCtx, uint32(a.JobID)); kerr != nil {
					return actool.Errorf(fmt.Sprintf("kill job: %v", kerr)), nil
				}
				return actool.Text("job stopped"), nil
			default:
				return actool.Errorf(fmt.Sprintf("unknown action %q", a.Action)), nil
			}
		})
}


// beaconTaskOutputFromProto is used by tests: unmarshal a beacon task response
// into the captured output string.
func beaconTaskOutputFromProto(raw []byte) string {
	var exec sliverpb.Execute
	if proto.Unmarshal(raw, &exec) != nil {
		return ""
	}
	return strings.TrimSpace(string(exec.GetStdout()) + "\n" + string(exec.GetStderr()))
}
