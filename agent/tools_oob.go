package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/oob"
)

// oobServerFromContext carries an optional OOB server for the current run.
// The server binds loopback by default; when nil, oob_probe starts a process
// local one on first use and reuses it for the process lifetime.
var processOOBServer *oob.Server

// oobServer returns the process-wide OOB server, starting it lazily.
func oobServer() (*oob.Server, error) {
	if processOOBServer == nil {
		s := oob.NewServer("")
		if _, err := s.Start(); err != nil {
			return nil, err
		}
		processOOBServer = s
	}
	return processOOBServer, nil
}

// oobProbe issues a task-scoped callback URL and reads hits for it. A callback
// hit is recorded evidence; the worker still confirms the impact.
func (t *ToolSet) oobProbe() actool.CoreTool {
	return writeTool("oob_probe",
		"Issue a task-scoped out-of-band callback URL/token for blind-vulnerability testing, or read the hits recorded for a token. Actions: `issue` returns a URL to embed in a blind payload; `hits` lists callbacks received for a token. A hit is recorded evidence, not proof by itself.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"issue", "hits"}, "description": "issue a new callback URL or read hits"},
			"token":    str("token returned by issue (required for hits)"),
			"ttl_secs": intp("token lifetime in seconds (default 3600)"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("oob_probe requires a task context"), nil
			}
			var a struct {
				Action  string `json:"action"`
				Token   string `json:"token"`
				TTLSecs int    `json:"ttl_secs"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			srv, err := oobServer()
			if err != nil {
				return actool.Errorf("oob server unavailable: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "issue":
				ttl := time.Duration(a.TTLSecs) * time.Second
				if ttl <= 0 {
					ttl = time.Hour
				}
				tok, err := srv.Issue(t.taskID, ttl)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, err := t.as.CreateOOBCallback(t.taskID, tok.Value, "http", tok.ExpiresAt); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if t.ownerNode > 0 {
					_ = t.as.BindOOBOrigin(t.taskID, tok.Value, t.ownerNode)
				}
				b, _ := json.MarshalIndent(tok, "", "  ")
				return actool.Text(string(b)), nil
			case "hits":
				if strings.TrimSpace(a.Token) == "" {
					return actool.Errorf("token is required for hits"), nil
				}
				hits := srv.Hits(t.taskID, a.Token)
				b, _ := json.MarshalIndent(hits, "", "  ")
				return actool.Text(string(b)), nil
			default:
				return actool.Errorf("action must be issue or hits"), nil
			}
		})
}
