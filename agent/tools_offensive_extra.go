package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/audit"
	"github.com/syrex1013/ThreatX/c2"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/egress"
	"github.com/syrex1013/ThreatX/ingest"
	"github.com/syrex1013/ThreatX/mobile/apk"
	"github.com/syrex1013/ThreatX/mobile/wechat"
	"github.com/syrex1013/ThreatX/protocols"
	"github.com/syrex1013/ThreatX/recording"
	"github.com/syrex1013/ThreatX/surfaces"
	"github.com/syrex1013/ThreatX/vulndb"
)

var (
	c2ListenersMu sync.Mutex
	c2Listeners   = map[int64]*c2.Listener{}
)

// OffensiveExtraTools returns the tools for C2, post-ex, FOFA, APK, WeChat,
// VulnDB, protocols, specialized surfaces, SAST audit and retest recording.
func (t *ToolSet) OffensiveExtraTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.c2LabTool(), t.sliverC2Tool(), t.postexTool(), t.fofaQueryTool(), t.reconLookupTool(), t.publicRpcTool(), t.apkTool(), t.wechatTool(),
		t.vulndbTool(), t.protocolProbeTool(), t.surfaceTool(), t.sastAuditTool(),
		t.retestRecordTool(), t.egressPlanTool(),
	}
}

func (t *ToolSet) c2LabTool() actool.CoreTool {
	return writeTool("c2_lab",
		"Native C2 & Payload Lab: start/stop a loopback authenticated listener, queue commands for registered implants, list implants/tasks, and generate implant payload metadata (script + sha256, never executed). Actions: start, stop, queue, implants, tasks, payload.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"start", "stop", "queue", "implants", "tasks", "payload"}, "description": "C2 operation"},
			"bind":     str("listener bind address (default 127.0.0.1:0)"),
			"mode":     str("egress mode: direct|proxy|tunnel (default direct)"),
			"implant":  str("implant id"),
			"command":  str("command to queue"),
			"args":     str("command args"),
			"platform": str("payload platform: bash|powershell"),
			"callback": str("payload callback URL"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action, Bind, Mode, Implant, Command, Args, Platform, Callback string
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			key := t.taskID
			switch strings.ToLower(a.Action) {
			case "start":
				mode := a.Mode
				if mode == "" {
					mode = c2.EgressDirect
				}
				l, err := c2.NewListener(a.Bind, "", mode)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				addr, err := l.Start()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				l.TaskID = key
				c2ListenersMu.Lock()
				if old := c2Listeners[key]; old != nil {
					_ = old.Close()
				}
				c2Listeners[key] = l
				c2ListenersMu.Unlock()
				return jsonResult(map[string]any{"url": "http://" + addr, "token": l.Token, "mode": mode})
			case "stop":
				c2ListenersMu.Lock()
				l := c2Listeners[key]
				delete(c2Listeners, key)
				c2ListenersMu.Unlock()
				if l == nil {
					return actool.Text("no C2 listener for this task"), nil
				}
				_ = l.Close()
				return actool.Text("C2 listener stopped"), nil
			case "queue":
				c2ListenersMu.Lock()
				l := c2Listeners[key]
				c2ListenersMu.Unlock()
				if l == nil {
					return actool.Errorf("no C2 listener running; call action=start"), nil
				}
				task, err := l.QueueTask(a.Implant, a.Command, a.Args)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(task)
			case "implants", "tasks":
				c2ListenersMu.Lock()
				l := c2Listeners[key]
				c2ListenersMu.Unlock()
				if l == nil {
					return actool.Errorf("no C2 listener running; call action=start"), nil
				}
				if strings.ToLower(a.Action) == "implants" {
					return jsonResult(l.Implants())
				}
				return jsonResult(l.Tasks())
			case "payload":
				art, err := c2.GeneratePayload(c2.PayloadSpec{ImplantID: a.Implant, Platform: a.Platform, Callback: a.Callback}, "")
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(art)
			default:
				return actool.Errorf("unknown action"), nil
			}
		})
}

func (t *ToolSet) postexTool() actool.CoreTool {
	return writeTool("postex_toolchain",
		"Post-ex & Windows AD toolchain: check installed prerequisites (impacket, netexec, evil-winrm, chisel, ligolo-ng, certipy, bloodhound, kerbrute) or generate guarded command plans for getshell/lateral workflows. Actions: availability, plan, run. `run` executes the generated argv only when confirmed=true and target is inside approved scope.",
		obj(map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"availability", "plan", "run"}, "description": "operation"},
			"tool":      str("workflow: secretsdump|smb|winrm|chisel|ligolo|certipy|bloodhound|kerbrute"),
			"target":    str("target host (must be in scope)"),
			"user":      str("username (domain\\user or user@domain)"),
			"password":  str("password (redacted from output)"),
			"confirmed": map[string]any{"type": "boolean", "description": "operator confirmation required for run"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action    string `json:"action"`
				Tool      string `json:"tool"`
				Target    string `json:"target"`
				User      string `json:"user"`
				Password  string `json:"password"`
				Confirmed bool   `json:"confirmed"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			tools := map[string]string{"secretsdump": "impacket-secretsdump", "smb": "nxc", "winrm": "evil-winrm", "chisel": "chisel", "ligolo": "ligolo-ng", "certipy": "certipy", "bloodhound": "bloodhound-python", "kerbrute": "kerbrute"}
			if strings.EqualFold(a.Action, "availability") {
				out := map[string]any{}
				for k, bin := range tools {
					_, err := exec.LookPath(bin)
					out[k] = map[string]any{"binary": bin, "available": err == nil}
				}
				return jsonResult(out)
			}
			bin, ok := tools[strings.ToLower(strings.TrimSpace(a.Tool))]
			if !ok {
				return actool.Errorf("unknown tool workflow; use availability to list"), nil
			}
			if strings.TrimSpace(a.Target) == "" {
				return actool.Errorf("target is required"), nil
			}
			if err := toolTargetInScope(ctx, a.Target); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			argv, err := postexCommand(strings.ToLower(a.Tool), a.Target, a.User)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			plan := map[string]any{"argv": argv, "doctrine": postexDoctrine(strings.ToLower(a.Tool)), "scope_checked": true}
			if !strings.EqualFold(a.Action, "run") {
				return jsonResult(plan)
			}
			if !a.Confirmed {
				return actool.Errorf("run requires confirmed=true"), nil
			}
			if _, err := exec.LookPath(bin); err != nil {
				return actool.Errorf("prerequisite " + bin + " not found on PATH"), nil
			}
			cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
			if a.Password != "" {
				cmd.Env = append(os.Environ(), "THREATX_POSTEX_PASSWORD="+a.Password)
			}
			out, err := cmd.CombinedOutput()
			text := string(out)
			if a.Password != "" {
				text = strings.ReplaceAll(text, a.Password, "[redacted]")
			}
			if len(text) > 16*1024 {
				text = text[:16*1024]
			}
			res := map[string]any{"argv": argv, "output": text, "doctrine": plan["doctrine"]}
			if err != nil {
				res["error"] = err.Error()
			}
			return jsonResult(res)
		})
}

func toolTargetInScope(ctx context.Context, target string) error {
	host := target
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if j := strings.IndexAny(host, "/: "); j >= 0 {
		host = host[:j]
	}
	if strings.TrimSpace(host) == "" {
		return errors.New("target is required")
	}
	// Real gate check: refuse targets the target gate blocks or that have no
	// approval yet, mirroring the dialer for the exec-based workflows whose
	// egress cannot pass through PinnedDialer. No scope attached: accept.
	if err := credMatrixGateCheck(ctx, "postex_toolchain", "https://"+host); err != nil {
		return fmt.Errorf("target %s: %w", target, err)
	}
	return nil
}

func postexCommand(tool, target, user string) ([]string, error) {
	switch tool {
	case "secretsdump":
		if user == "" {
			user = "administrator"
		}
		return []string{"impacket-secretsdump", user + "@" + target}, nil
	case "smb":
		args := []string{"nxc", "smb", target}
		if user != "" {
			args = append(args, "-u", user)
		}
		return append(args, "--shares"), nil
	case "winrm":
		args := []string{"evil-winrm", "-i", target}
		if user != "" {
			args = append(args, "-u", user)
		}
		return args, nil
	case "chisel":
		return []string{"chisel", "client", target + ":8080", "R:socks"}, nil
	case "ligolo":
		return []string{"ligolo-ng", "-connect", target + ":11601", "-ignore-cert"}, nil
	case "certipy":
		return []string{"certipy", "find", "-u", user, "-target", target}, nil
	case "bloodhound":
		return []string{"bloodhound-python", "-d", target, "-c", "All"}, nil
	case "kerbrute":
		return []string{"kerbrute", "userenum", "--dc", target, "users.txt"}, nil
	default:
		return nil, os.ErrInvalid
	}
}

func postexDoctrine(tool string) string {
	switch tool {
	case "secretsdump":
		return "Confirmed admin creds -> secretsdump -> collect NTLM hashes -> credential reuse against internal services; stop on lockout."
	case "smb", "winrm":
		return "Valid domain creds -> enumerate shares or WinRM -> read loot only; never modify production data without a finding."
	case "chisel", "ligolo":
		return "Get initial foothold -> start tunnel -> enumerate internal services from pivot host -> record pivot path in attack_state."
	case "certipy":
		return "Enumerate AD CS -> identify ESC templates -> request cert for user -> validate auth -> record in attack_state."
	case "bloodhound":
		return "Domain creds -> collect graph -> find shortest path to DA -> validate only granted rights."
	case "kerbrute":
		return "Validate usernames against KDC -> bounded attempts -> note lockout policy first."
	}
	return ""
}

func (t *ToolSet) fofaQueryTool() actool.CoreTool {
	return writeTool("fofa_query",
		"Preview bulk targets from a FOFA query (operator email/key taken from FOFA_EMAIL/FOFA_KEY env). Preview is bounded and never auto-imported; import requires approved=true. The API key is never echoed in errors or output.",
		obj(map[string]any{
			"query":     str("FOFA query string"),
			"page_size": intp("results per page, max 100 (default 20)"),
			"max_pages": intp("max pages, max 10 (default 1)"),
			"approved":  map[string]any{"type": "boolean", "description": "operator approval for import"},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query    string `json:"query"`
				PageSize int    `json:"page_size"`
				MaxPages int    `json:"max_pages"`
				Approved bool   `json:"approved"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			prev, err := ingest.Query(ctx, ingest.FOFAConfig{
				Email: os.Getenv("FOFA_EMAIL"), Key: os.Getenv("FOFA_KEY"),
				PageSize: a.PageSize, MaxPages: a.MaxPages, Client: t.probeHTTPClient(ctx, "fofa_query"),
			}, a.Query)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Approved {
				ingest.Approve(prev)
			}
			return jsonResult(prev)
		})
}

func (t *ToolSet) apkTool() actool.CoreTool {
	return writeTool("apk_analyze",
		"Mobile/APK pipeline: report external tool availability, parse `aapt dump badging` output, parse an apk manifest JSON, extract backend API URLs from decoded sources, or generate dynamic instrumentation/repackage commands. Local parsing only unless a tool is explicitly invoked.",
		obj(map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"availability", "parse_badging", "extract_apis", "manifest", "dynamic", "repackage_args"}, "description": "operation"},
			"output":      str("aapt badging output or manifest JSON"),
			"path":        str("directory for extract_apis"),
			"package":     str("Android package id for dynamic setup"),
			"decoded_dir": str("apktool decoded directory"),
			"output_apk":  str("output apk path"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action, Output, Path, Package, DecodedDir, OutputAPK string
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch a.Action {
			case "availability":
				return jsonResult(apk.Availability())
			case "parse_badging":
				return jsonResult(apk.ParseBadging(a.Output))
			case "manifest":
				info, err := apk.AnalyzeManifest([]byte(a.Output))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(info)
			case "extract_apis":
				if a.Path == "" {
					return actool.Errorf("path is required"), nil
				}
				apis, err := apk.ExtractAPIs(a.Path, 100)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(apis)
			case "dynamic":
				cmds, err := apk.DynamicSetup(a.Package)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(cmds)
			case "repackage_args":
				args, err := apk.BuildRepackageArgs(apk.RepackageSpec{DecodedDir: a.DecodedDir, OutputAPK: a.OutputAPK})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(args)
			default:
				return actool.Errorf("unknown action"), nil
			}
		})
}

func (t *ToolSet) wechatTool() actool.CoreTool {
	return writeTool("wechat_pipeline",
		"WeChat Mini-Program pipeline: analyze an unpacked directory or raw .wxapkg file for endpoints, redacted secrets and cloud environment ids; or plan bounded A/B authorization tests (requires approved=true and explicit approved_targets; planning sends no traffic).",
		obj(map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"analyze", "plan_ab"}, "description": "operation"},
			"path":      str("unpacked directory or .wxapkg file path"),
			"plan_json": str("JSON ABTestPlanOptions for plan_ab"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action, Path, PlanJSON string
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Action == "plan_ab" {
				var opts wechat.ABTestPlanOptions
				if err := json.Unmarshal([]byte(a.PlanJSON), &opts); err != nil {
					return actool.Errorf("plan_json: " + err.Error()), nil
				}
				plan, err := wechat.PlanABTests(opts)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(plan)
			}
			if a.Path == "" {
				return actool.Errorf("path is required"), nil
			}
			st, err := os.Stat(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if st.IsDir() {
				rep, err := wechat.AnalyzeDirectory(a.Path)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(rep)
			}
			data, err := os.ReadFile(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rep, err := wechat.AnalyzePackage(data)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rep)
		})
}

func (t *ToolSet) vulndbTool() actool.CoreTool {
	return writeTool("vulndb_lookup",
		"KEV-driven CVE hunting: match a banner/asset string against the embedded CISA KEV catalog, read offline catalog metadata, or sync a feed with ETag caching. Returns CVE ids, vendor/product and required action.",
		obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"match", "version", "sync"}, "description": "operation"},
			"query":  str("banner/asset string for match, or feed URL for sync"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Action, Query string }
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch a.Action {
			case "version":
				return jsonResult(vulndb.Version())
			case "match":
				hits, err := vulndb.Match(a.Query)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(hits)
			case "sync":
				res, err := vulndb.SyncKEV(ctx, a.Query, filepath.Join(t.workBase, "vulndb"), nil)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(res)
			default:
				return actool.Errorf("unknown action"), nil
			}
		})
}

func (t *ToolSet) protocolProbeTool() actool.CoreTool {
	return writeTool("protocol_probe",
		"Safe read-only probe for 15 middleware protocols (mqtt, amqp, kafka, redis, memcached, mongodb, mysql, postgres, elasticsearch, rabbitmq-mgmt, zookeeper, etcd, consul, cassandra, nats). Uses a scope-gated dialer and bounded timeout; returns reachability and a sanitized banner.",
		obj(map[string]any{
			"protocol":   str("protocol name (list with action=list)"),
			"addr":       str("host:port"),
			"timeout_ms": intp("timeout in ms (default 5000)"),
			"action":     str("probe (default) or list"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Protocol, Addr, Action string
				TimeoutMS              int `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Action == "list" {
				return jsonResult(protocols.Adapters())
			}
			d := t.probeDialer(ctx, "protocol_probe")
			res, err := protocols.Probe(ctx, func(c context.Context, network, addr string) (net.Conn, error) {
				return d(c, network, addr)
			}, a.Protocol, a.Addr, time.Duration(a.TimeoutMS)*time.Millisecond)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) surfaceTool() actool.CoreTool {
	return writeTool("surface_toolchain",
		"Specialized protocol & surface toolchains (IoT, satellite, wireless, hardware, smart-contract): list workflows with dependencies and availability, or generate a guarded read-only command plan for a target.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"list", "plan"}, "description": "operation"},
			"workflow": str("workflow name"),
			"target":   str("target for plan"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Action, Workflow, Target string }
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Action == "list" {
				type wf struct {
					surfaces.Workflow
					Available bool     `json:"available"`
					Missing   []string `json:"missing,omitempty"`
				}
				var out []wf
				for _, w := range surfaces.Workflows() {
					out = append(out, wf{w, surfaces.Available(w), surfaces.MissingDependencies(w)})
				}
				return jsonResult(out)
			}
			var found *surfaces.Workflow
			for _, w := range surfaces.Workflows() {
				if w.Name == a.Workflow {
					cp := w
					found = &cp
				}
			}
			if found == nil {
				return actool.Errorf("unknown workflow " + a.Workflow), nil
			}
			plan, err := surfaces.CommandPlan(*found, a.Target)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"argv": plan, "workflow": found, "missing_dependencies": surfaces.MissingDependencies(*found)})
		})
}

func (t *ToolSet) sastAuditTool() actool.CoreTool {
	return writeTool("sast_audit",
		"White-box SAST audit: scan a local source directory with the bundled 57-rule ruleset (no network), pull an allowlisted GitHub/GitLab repo and scan it, trace source-sanitizer-sink flows, or report external tool availability (semgrep, noir).",
		obj(map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"scan_local", "scan_repo", "trace", "tools"}, "description": "operation"},
			"path":      str("local source directory"),
			"repo_url":  str("https://github.com/... or https://gitlab.com/..."),
			"content":   str("source text for trace"),
			"source":    str("source regex"),
			"sanitizer": str("sanitizer regex"),
			"sink":      str("sink regex"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action, Path, RepoURL, Content, Source, Sanitizer, Sink string
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch a.Action {
			case "tools":
				return jsonResult(map[string]bool{"semgrep": audit.SemgrepAvailable(), "noir": audit.NoirAvailable()})
			case "scan_local":
				if a.Path == "" {
					return actool.Errorf("path is required"), nil
				}
				findings, err := audit.ScanLocal(ctx, a.Path)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(findings)
			case "scan_repo":
				dest := filepath.Join(os.TempDir(), "threatx-audit-"+strconvNow())
				sha, err := audit.PullRepo(ctx, a.RepoURL, dest)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				defer os.RemoveAll(dest)
				findings, err := audit.ScanLocal(ctx, dest)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"commit_sha": sha, "findings": findings})
			case "trace":
				flows, err := audit.TraceSource(a.Content, audit.TraceSpec{Source: a.Source, Sanitizer: a.Sanitizer, Sink: a.Sink})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(flows)
			default:
				return actool.Errorf("unknown action"), nil
			}
		})
}

func strconvNow() string {
	return strings.ReplaceAll(time.Now().UTC().Format("20060102T150405.000"), ".", "")
}

func (t *ToolSet) retestRecordTool() actool.CoreTool {
	return writeTool("retest_record",
		"Replay exact stored PoC commands into a deterministic transcript recording (optionally encoded with ffmpeg). Failed commands discard the recording and delete its artifact. Returns recorded/discarded status, hash and transcript.",
		obj(map[string]any{
			"finding_id": intp("finding id"),
			"retest_id":  intp("retest id"),
			"commands":   str("JSON array of {argv:[...], redacted:[...]} commands"),
			"encode":     map[string]any{"type": "boolean", "description": "encode video when ffmpeg is available"},
		}, "finding_id", "commands"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64           `json:"finding_id"`
				RetestID  int64           `json:"retest_id"`
				Commands  json.RawMessage `json:"commands"`
				Encode    bool            `json:"encode"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			var cmds []recording.CommandSpec
			if err := json.Unmarshal(a.Commands, &cmds); err != nil {
				return actool.Errorf("commands: " + err.Error()), nil
			}
			outDir := filepath.Join(os.TempDir(), "threatx-recordings")
			if strings.TrimSpace(t.workBase) != "" {
				outDir = filepath.Join(t.workBase, "recordings")
			}
			res, err := recording.Run(ctx, recording.Job{
				FindingID: a.FindingID, RetestID: a.RetestID, Commands: cmds, Encode: a.Encode,
				OutDir: outDir,
			})
			if err != nil {
				// fall back to temp dir when workBase is unwritable
				res, err = recording.Run(ctx, recording.Job{
					FindingID: a.FindingID, RetestID: a.RetestID, Commands: cmds, Encode: a.Encode,
					OutDir: filepath.Join(os.TempDir(), "threatx-recordings"),
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if t.as != nil {
				if id, err := t.as.CreateRetestRecording(a.FindingID, a.RetestID, t.taskID, res.Command); err == nil {
					_ = t.as.UpdateRetestRecording(id, res.Status, res.Path, res.Hash)
				}
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) egressPlanTool() actool.CoreTool {
	return writeTool("egress_plan",
		"Offensive egress routing plan: validate and persist a Clash/mihomo proxy subscription and/or SSH jump-host chain for this task. Actions: apply (default) stores the plan used by all probe/browser traffic; status returns the stored redacted plan; clear removes it. Secrets are never echoed.",
		obj(map[string]any{
			"action": str("apply|status|clear (default apply)"),
			"clash":  str("Clash/mihomo subscription YAML"),
			"jump":   str("SSH jump chain user@host:port,..."),
			"mode":   str("direct|proxy|tunnel"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Action, Clash, Jump, Mode string }
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "status":
				if t.as == nil || t.taskID <= 0 {
					return jsonResult(map[string]any{"configured": false})
				}
				rec, err := t.as.GetTaskEgressRoute(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if rec == nil || len(rec.Plan) == 0 {
					return jsonResult(map[string]any{"configured": false})
				}
				plan, err := egress.UnmarshalStored(t.taskID, rec.Plan)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				res := plan.Redacted()
				res["configured"] = true
				if rec.UpdatedAt != "" {
					res["updated_at"] = rec.UpdatedAt
				}
				return jsonResult(res)
			case "clear":
				if t.as != nil && t.taskID > 0 {
					if err := t.as.SaveTaskEgressRoute(t.taskID, nil); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				}
				t.CloseEgressProxies()
				return jsonResult(map[string]any{"cleared": true})
			}
			mode := a.Mode
			if mode == "" {
				mode = "proxy"
			}
			plan := &egress.TaskRoutePlan{TaskID: max64(t.taskID, 1), ScopeTaskID: max64(t.taskID, 1), Mode: mode}
			if strings.TrimSpace(a.Clash) != "" {
				entries, err := egress.ParseClashSubscription([]byte(a.Clash))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				plan.Pool = entries
			}
			if strings.TrimSpace(a.Jump) != "" {
				jumps, err := egress.ParseSSHJumpChain(a.Jump)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				plan.JumpHosts = jumps
			}
			if err := plan.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res := plan.Redacted()
			if t.as != nil && t.taskID > 0 {
				raw, err := plan.MarshalStored()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := t.as.SaveTaskEgressRoute(t.taskID, raw); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				res["persisted"] = true
				loopback := ""
				if p := plan.Pick(); p != nil {
					loopback = p.RedactedURI()
				}
				if b, err := t.as.AddTaskProxyBinding(t.taskID, db.TaskProxyBinding{ProxyID: loopback, LoopbackAddr: loopback, Mode: "egress", JumpHostID: a.Jump}); err == nil {
					res["binding_id"] = b.ID
				}
			}
			return jsonResult(res)
		})
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
