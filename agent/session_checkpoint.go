package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/memory"
)

const sessionCheckpointCategory = "session_checkpoint"

// WorkingMemoryHandoffMaxBytes is the hard byte cap for a structured handoff.
const WorkingMemoryHandoffMaxBytes = 2048

// TestedSurface is one concrete surface attempt carried across a session reset.
type TestedSurface struct {
	Host   string `json:"host,omitempty"`
	Path   string `json:"path,omitempty"`
	Method string `json:"method,omitempty"`
	Status int    `json:"status,omitempty"`
	Tool   string `json:"tool,omitempty"`
	Note   string `json:"note,omitempty"`
}

// EvidenceAnchor pins node/traffic evidence across the handoff.
type EvidenceAnchor struct {
	NodeID     int64  `json:"node_id,omitempty"`
	TrafficRef string `json:"traffic_ref,omitempty"`
}

// WorkingMemoryHandoff is the bounded structured working-memory schema.
type WorkingMemoryHandoff struct {
	TestedSurfaces   []TestedSurface  `json:"tested_surfaces"`
	ObservedControls []string         `json:"observed_controls"`
	OpenLeads        []string         `json:"open_leads"`
	EvidenceAnchors  []EvidenceAnchor `json:"evidence_anchors"`
	Contradictions   []string         `json:"contradictions"`
}

var (
	handoffURLRe      = regexp.MustCompile(`https?://[^\s"'<>]+`)
	handoffStatusRe   = regexp.MustCompile(`(?i)\bHTTP/\d(?:\.\d)?\s+(\d{3})`)
	handoffTrafficRe  = regexp.MustCompile(`(?i)traffic(?:_ref|_id| ref| id)\s*[:=]\s*([A-Za-z0-9_.:-]{4,})`)
	handoffNodeRe     = regexp.MustCompile(`(?i)node[\s#:=]+(\d+)`)
	handoffControlKWs = []string{"waf", "rate limit", "ratelimit", "429", "403", "captcha", "cloudflare", "auth required", "unauthorized", "forbidden", "blocked", "challenge"}
)

func clipHandoff(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

func parseHandoffToolInput(name string, raw []byte) (command string) {
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		for _, k := range []string{"command", "url", "path", "endpoint"} {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
	}
	return strings.TrimSpace(string(raw))
}

// ExtractWorkingMemoryHandoff deterministically builds the structured handoff
// from a Norma transcript. It never calls a model.
func ExtractWorkingMemoryHandoff(tx *transcript.Store, sessionID string) WorkingMemoryHandoff {
	h := WorkingMemoryHandoff{
		TestedSurfaces: []TestedSurface{}, ObservedControls: []string{},
		OpenLeads: []string{}, EvidenceAnchors: []EvidenceAnchor{}, Contradictions: []string{},
	}
	if tx == nil || strings.TrimSpace(sessionID) == "" {
		return h
	}
	recs, err := tx.Load(tx.MainPath(sessionID))
	if err != nil || len(recs) == 0 {
		return h
	}
	seenSurface := map[string]bool{}
	seenAnchor := map[string]bool{}
	seenLead := map[string]bool{}
	seenControl := map[string]bool{}
	addSurface := func(ts TestedSurface) {
		if ts.Host == "" && ts.Path == "" && ts.Note == "" {
			return
		}
		key := ts.Method + "|" + ts.Host + "|" + ts.Path + "|" + ts.Note
		if seenSurface[key] {
			return
		}
		seenSurface[key] = true
		h.TestedSurfaces = append(h.TestedSurfaces, ts)
	}
	addLead := func(s string) {
		s = clipHandoff(s, 180)
		if s == "" || seenLead[s] {
			return
		}
		seenLead[s] = true
		h.OpenLeads = append(h.OpenLeads, s)
	}
	addControl := func(s string) {
		s = clipHandoff(s, 140)
		if s == "" || seenControl[s] {
			return
		}
		seenControl[s] = true
		h.ObservedControls = append(h.ObservedControls, s)
	}
	addAnchor := func(a EvidenceAnchor) {
		key := fmt.Sprintf("%d|%s", a.NodeID, a.TrafficRef)
		if (a.NodeID <= 0 && a.TrafficRef == "") || seenAnchor[key] {
			return
		}
		seenAnchor[key] = true
		h.EvidenceAnchors = append(h.EvidenceAnchors, a)
	}
	lastToolInput := ""
	for _, rec := range recs {
		if rec.Type != "message" || rec.Message == nil {
			continue
		}
		msg := *rec.Message
		switch msg.Role {
		case llm.RoleAssistant:
			for _, block := range msg.Content {
				switch block.Type {
				case llm.BlockToolUse:
					cmd := parseHandoffToolInput(block.Name, block.Input)
					lastToolInput = cmd
					note := clipHandoff(cmd, 160)
					if urls := handoffURLRe.FindAllString(cmd, 4); len(urls) > 0 {
						for _, rawURL := range urls {
							rawURL = strings.TrimRight(rawURL, `.,;:'")`)
							host, path := splitHandoffURL(rawURL)
							addSurface(TestedSurface{Host: host, Path: path, Method: "GET", Tool: clipHandoff(block.Name, 24), Note: note})
						}
					} else if strings.TrimSpace(cmd) != "" {
						addSurface(TestedSurface{Tool: clipHandoff(block.Name, 24), Note: note})
					}
					if m := handoffTrafficRe.FindStringSubmatch(cmd); len(m) == 2 {
						addAnchor(EvidenceAnchor{TrafficRef: m[1]})
					}
					if m := handoffNodeRe.FindStringSubmatch(cmd); len(m) == 2 {
						var id int64
						_, _ = fmt.Sscan(m[1], &id)
						addAnchor(EvidenceAnchor{NodeID: id})
					}
				case llm.BlockText:
					text := strings.TrimSpace(block.Text)
					if text != "" {
						low := strings.ToLower(text)
						for _, kw := range handoffControlKWs {
							if strings.Contains(low, kw) {
								addControl(clipHandoff(text, 140))
								break
							}
						}
						// A concise hypothesis/next-step line becomes an open lead.
						if len(h.OpenLeads) < 8 && (strings.Contains(low, "next") || strings.Contains(low, "try") || strings.Contains(low, "hypothes") || strings.Contains(low, "verify") || strings.Contains(low, "todo")) {
							addLead(text)
						}
					}
				}
			}
		case llm.RoleUser:
			for _, block := range msg.Content {
				if block.Type != llm.BlockToolResult {
					continue
				}
				out := strings.TrimSpace(block.Text)
				if out == "" {
					continue
				}
				low := strings.ToLower(out)
				status := 0
				if m := handoffStatusRe.FindStringSubmatch(out); len(m) == 2 {
					_, _ = fmt.Sscan(m[1], &status)
				}
				if status > 0 && lastToolInput != "" {
					if urls := handoffURLRe.FindAllString(lastToolInput, 2); len(urls) > 0 {
						host, path := splitHandoffURL(strings.TrimRight(urls[0], `.,;:'")`))
						addSurface(TestedSurface{Host: host, Path: path, Method: "GET", Status: status, Tool: "Bash", Note: clipHandoff(lastToolInput, 120)})
					}
				}
				for _, kw := range handoffControlKWs {
					if strings.Contains(low, kw) {
						addControl(clipHandoff(out, 140))
						break
					}
				}
				if m := handoffTrafficRe.FindStringSubmatch(out); len(m) == 2 {
					addAnchor(EvidenceAnchor{TrafficRef: m[1]})
				}
				if m := handoffNodeRe.FindStringSubmatch(out); len(m) == 2 {
					var id int64
					_, _ = fmt.Sscan(m[1], &id)
					addAnchor(EvidenceAnchor{NodeID: id})
				}
			}
		}
	}
	return h
}

func splitHandoffURL(raw string) (host, path string) {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		host, path = s[:i], s[i:]
	} else {
		host = s
	}
	if i := strings.Index(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	host = strings.ToLower(host)
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if path == "" {
		path = "/"
	}
	return host, path
}

// DetectHandoffContradictions flags mismatches against existing confirmed
// memory entries / failed angles for the same host instead of allowing a silent
// overwrite. Contradictions are appended for verification.
func DetectHandoffContradictions(ctx context.Context, pg *db.DB, explorationID int64, h *WorkingMemoryHandoff) {
	if h == nil || pg == nil || explorationID <= 0 {
		return
	}
	hosts := map[string]bool{}
	for _, s := range h.TestedSurfaces {
		if s.Host != "" {
			hosts[strings.ToLower(s.Host)] = true
		}
	}
	if len(hosts) == 0 {
		return
	}
	var taskID int64
	_ = pg.QueryRowContext(ctx, `SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1`, explorationID).Scan(&taskID)
	// Existing dead-end failed angles for the same host contradict a fresh 2xx surface.
	if taskID > 0 {
		if angles, err := pg.Assets().ListFailedAngles(taskID, 100); err == nil {
			for _, f := range angles {
				host := strings.ToLower(strings.TrimSpace(f.Host))
				if host != "" && !hosts[host] {
					continue
				}
				txt := strings.ToLower(f.Angle + " " + f.Reason)
				dead := strings.Contains(txt, "dead") || strings.Contains(txt, "403") || strings.Contains(txt, "404") || strings.Contains(txt, "blocked") || strings.Contains(txt, "nxdomain")
				if !dead {
					continue
				}
				for _, s := range h.TestedSurfaces {
					if strings.ToLower(s.Host) != host {
						continue
					}
					if s.Status >= 200 && s.Status < 300 {
						h.Contradictions = append(h.Contradictions, clipHandoff(fmt.Sprintf("surface %s%s returned %d but failed_angle says %s — verify before overwriting", s.Host, s.Path, s.Status, f.Angle), 240))
						break
					}
				}
			}
		}
	}
	// Existing dead_end semantic memory for the same host.
	rows, err := pg.QueryContext(ctx, `SELECT host, category, content FROM memory_entries
		WHERE exploration_id=$1 AND status='active' AND category='dead_end' LIMIT 50`, explorationID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var host, category, content string
		if err := rows.Scan(&host, &category, &content); err != nil {
			continue
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			for hh := range hosts {
				if strings.Contains(strings.ToLower(content), hh) {
					host = hh
					break
				}
			}
		}
		if host == "" || !hosts[host] {
			continue
		}
		for _, s := range h.TestedSurfaces {
			if strings.ToLower(s.Host) == host && s.Status >= 200 && s.Status < 300 {
				h.Contradictions = append(h.Contradictions, clipHandoff(fmt.Sprintf("surface %s%s returned %d while memory dead_end records: %s — verify instead of overwriting", s.Host, s.Path, s.Status, content), 240))
				break
			}
		}
	}
	if len(h.Contradictions) > 6 {
		h.Contradictions = h.Contradictions[:6]
	}
}

// MarshalWorkingMemoryHandoff serializes h as compact JSON and enforces the
// hard <= 2 KB cap while keeping valid JSON.
func MarshalWorkingMemoryHandoff(h WorkingMemoryHandoff) string {
	if h.TestedSurfaces == nil {
		h.TestedSurfaces = []TestedSurface{}
	}
	if h.ObservedControls == nil {
		h.ObservedControls = []string{}
	}
	if h.OpenLeads == nil {
		h.OpenLeads = []string{}
	}
	if h.EvidenceAnchors == nil {
		h.EvidenceAnchors = []EvidenceAnchor{}
	}
	if h.Contradictions == nil {
		h.Contradictions = []string{}
	}
	encode := func(x WorkingMemoryHandoff) ([]byte, bool) {
		b, err := json.Marshal(x)
		if err != nil {
			return nil, false
		}
		return b, len(b) <= WorkingMemoryHandoffMaxBytes
	}
	for i := 0; i < 32; i++ {
		if b, ok := encode(h); ok {
			return string(b)
		}
		// Trim the largest/least critical parts first.
		switch {
		case len(h.TestedSurfaces) > 2:
			h.TestedSurfaces = h.TestedSurfaces[len(h.TestedSurfaces)-2:]
		case len(h.OpenLeads) > 2:
			h.OpenLeads = h.OpenLeads[:len(h.OpenLeads)-1]
		case len(h.ObservedControls) > 1:
			h.ObservedControls = h.ObservedControls[:len(h.ObservedControls)-1]
		case len(h.Contradictions) > 1:
			h.Contradictions = h.Contradictions[:len(h.Contradictions)-1]
		case len(h.EvidenceAnchors) > 1:
			h.EvidenceAnchors = h.EvidenceAnchors[:len(h.EvidenceAnchors)-1]
		case len(h.TestedSurfaces) == 2:
			h.TestedSurfaces = h.TestedSurfaces[1:]
		case len(h.TestedSurfaces) == 1:
			h.TestedSurfaces[0].Note = clipHandoff(h.TestedSurfaces[0].Note, 60)
		default:
			if b, ok := encode(h); ok {
				return string(b)
			}
			b, _ := json.Marshal(WorkingMemoryHandoff{
				TestedSurfaces: []TestedSurface{}, ObservedControls: []string{},
				OpenLeads:       []string{clipHandoff(strings.Join(h.OpenLeads, "; "), 700)},
				EvidenceAnchors: []EvidenceAnchor{}, Contradictions: []string{},
			})
			if len(b) <= WorkingMemoryHandoffMaxBytes {
				return string(b)
			}
			empty, _ := json.Marshal(WorkingMemoryHandoff{TestedSurfaces: []TestedSurface{}, ObservedControls: []string{}, OpenLeads: []string{}, EvidenceAnchors: []EvidenceAnchor{}, Contradictions: []string{}})
			return string(empty)
		}
	}
	b, _ := json.Marshal(WorkingMemoryHandoff{TestedSurfaces: []TestedSurface{}, ObservedControls: []string{}, OpenLeads: []string{}, EvidenceAnchors: []EvidenceAnchor{}, Contradictions: []string{}})
	return string(b)
}

// ExtractSessionCheckpoint builds a bounded structured JSON handoff string from
// a Norma transcript. Backwards-compatible callers receive JSON text <= 2 KB.
func ExtractSessionCheckpoint(tx *transcript.Store, sessionID string) string {
	h := ExtractWorkingMemoryHandoff(tx, sessionID)
	return MarshalWorkingMemoryHandoff(h)
}

func priorAttemptCheckpointTitle(intentID int64) string {
	return fmt.Sprintf("intent #%d pre-reset checkpoint", intentID)
}

func plannerCheckpointTitle(explorationID int64) string {
	return fmt.Sprintf("planner exp%d pre-reset checkpoint", explorationID)
}

// persistSessionCheckpoint stores a checkpoint in durable memory (best-effort).
func persistSessionCheckpoint(ctx context.Context, pg *db.DB, explorationID int64, title, body string) {
	if pg == nil || strings.TrimSpace(body) == "" {
		return
	}
	mem := memory.New(pg).Scope(explorationID)
	_, _, _ = mem.Remember(ctx, memory.Entry{
		Kind:     memory.KindEpisodic,
		Category: sessionCheckpointCategory,
		Title:    title,
		Content:  body,
		TTL:      7 * 24 * time.Hour,
	})
}

func renderHandoffBlock(body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	// Structured JSON body: wrap in <working_memory_handoff> and keep the
	// legacy <prior_attempt_checkpoint> tag for existing prompts/tests.
	if json.Valid([]byte(body)) {
		return "\n\n<working_memory_handoff>\n" + body + "\n</working_memory_handoff>\n" +
			"\n<prior_attempt_checkpoint>\nStructured handoff above (tested_surfaces, observed_controls, open_leads, evidence_anchors, contradictions). Do NOT re-run commands/probes listed in tested_surfaces; treat contradictions as hypotheses to verify, not silent overwrites.\n</prior_attempt_checkpoint>"
	}
	return "\n\n<working_memory_handoff>\n{\"legacy_summary\":\"" + jsonEscape(clipHandoff(body, 1500)) + "\"}\n</working_memory_handoff>\n" +
		"\n<prior_attempt_checkpoint>\n" + body + "\n\nDo NOT re-run commands or probes listed in prior_attempt_checkpoint; continue from where the previous session stopped.\n</prior_attempt_checkpoint>"
}

func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	if len(b) >= 2 {
		return string(b[1 : len(b)-1])
	}
	return s
}

// PriorAttemptCheckpointBlock returns prompt XML for a stored pre-reset checkpoint.
func PriorAttemptCheckpointBlock(ctx context.Context, ts *db.ExplorationStore, intentID int64) string {
	if ts == nil || intentID <= 0 {
		return ""
	}
	mem := memory.New(ts.DB()).Scope(ts.ID())
	body, err := mem.ContentByTitle(ctx, sessionCheckpointCategory, priorAttemptCheckpointTitle(intentID))
	if err != nil || strings.TrimSpace(body) == "" {
		return ""
	}
	return renderHandoffBlock(body)
}

// PlannerPriorAttemptCheckpointBlock is the planner analogue of PriorAttemptCheckpointBlock.
func PlannerPriorAttemptCheckpointBlock(ctx context.Context, explorationID int64, pg *db.DB) string {
	if pg == nil || explorationID <= 0 {
		return ""
	}
	mem := memory.New(pg).Scope(explorationID)
	body, err := mem.ContentByTitle(ctx, sessionCheckpointCategory, plannerCheckpointTitle(explorationID))
	if err != nil || strings.TrimSpace(body) == "" {
		return ""
	}
	return renderHandoffBlock(body)
}

// CheckpointAndResetAgentSession extracts a bounded structured checkpoint,
// persists it, then resets the transcript.
func CheckpointAndResetAgentSession(ctx context.Context, tx *transcript.Store, workDir, sessionID, checkpointTitle string, pg *db.DB, explorationID int64) error {
	if checkpointTitle != "" {
		h := ExtractWorkingMemoryHandoff(tx, sessionID)
		DetectHandoffContradictions(ctx, pg, explorationID, &h)
		body := MarshalWorkingMemoryHandoff(h)
		if strings.TrimSpace(body) != "" && body != "{\"tested_surfaces\":[],\"observed_controls\":[],\"open_leads\":[],\"evidence_anchors\":[],\"contradictions\":[]}" {
			persistSessionCheckpoint(ctx, pg, explorationID, checkpointTitle, body)
		}
	}
	return ResetAgentSession(tx, workDir, sessionID)
}

// CheckpointAndResetIntentSession checkpoints then clears one worker intent session.
func (w *Worker) CheckpointAndResetIntentSession(ctx context.Context, pg *db.DB, explorationID, intentID int64) error {
	sid := WorkerSessionID(explorationID, intentID)
	return CheckpointAndResetAgentSession(ctx, w.tx, w.workDir, sid, priorAttemptCheckpointTitle(intentID), pg, explorationID)
}

// CheckpointAndResetSession checkpoints then clears the planner session.
func (p *Planner) CheckpointAndResetSession(ctx context.Context, pg *db.DB, explorationID int64) error {
	sid := fmt.Sprintf("exp%d-planner", explorationID)
	return CheckpointAndResetAgentSession(ctx, p.tx, p.workDir, sid, plannerCheckpointTitle(explorationID), pg, explorationID)
}
