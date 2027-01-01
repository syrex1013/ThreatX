package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// ErrPollLoopDetected is returned when a worker repeats identical read-only
// polls — either interleaved with sleep/Sleep, or issued back-to-back with no
// pause at all. Both shapes mean the model is not acting on the (identical)
// response and is degenerately re-issuing the same call, which floods the
// transcript; stop and escalate via ask_operator instead.
var ErrPollLoopDetected = errors.New("polling loop detected: repeated identical read-only calls with identical output; stop and use ask_operator to request a fresh instance or change approach")

const pollLoopRepeatThreshold = 3

// pollLoopRepeatThresholdNoSleep covers the fast degenerate loop: identical
// calls issued back-to-back with no sleep between them (observed at roughly
// one call per second against a failing egress endpoint). Higher than the
// sleep-gated threshold so that a legitimate short repeat (e.g. re-running a
// command once after a failed edit) is not misread as a loop.
const pollLoopRepeatThresholdNoSleep = 5

var (
	bashSleepRe      = regexp.MustCompile(`(?i)(?:^|[;&|\s])sleep\s+[0-9]+`)
	bashOnlySleepRe  = regexp.MustCompile(`(?i)^\s*(?:sleep\s+[0-9]+(?:\s*[;&|]+\s*)?)+\s*$`)
	bashMutateHintRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	untrustedFenceRe = regexp.MustCompile(`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?`)
)

// readOnlyProbeTools are bounded read-only probes whose identical repeats
// are treated as polling, same as Bash/WebFetch.
var readOnlyProbeTools = map[string]bool{
	"dir_probe": true, "nuclei_scan": true, "ssrf_probe": true, "tcp_probe": true,
	"sql_probe": true, "raw_http": true, "waf_probe": true, "waf_differential": true,
}

type pollStreak struct {
	respHash string
	repeats  int
}

type pollLoopDetector struct {
	pending  map[string]string // toolUseID -> canonical read-only poll signature
	streaks  map[string]*pollStreak
	sawSleep bool
}

func newPollLoopDetector() *pollLoopDetector {
	return &pollLoopDetector{pending: map[string]string{}, streaks: map[string]*pollStreak{}}
}

func (d *pollLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	if toolName == "Sleep" {
		d.sawSleep = true
		return
	}
	if toolName == "Bash" {
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		cmd := strings.TrimSpace(in.Command)
		if bashSleepRe.MatchString(cmd) {
			d.sawSleep = true
			if bashOnlySleepRe.MatchString(cmd) {
				return
			}
		}
		if cmd == "" || bashMutateHintRe.MatchString(cmd) {
			d.reset()
			return
		}
		d.pending[toolUseID] = "Bash:" + strings.Join(strings.Fields(cmd), " ")
		return
	}
	if toolName == "WebFetch" {
		var in struct {
			URL    string `json:"url"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m != "" && m != "GET" && m != "HEAD" {
			d.reset()
			return
		}
		d.pending[toolUseID] = "WebFetch:" + strings.TrimSpace(in.URL)
		return
	}
	if toolName == "http_request" {
		var in struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m != "" && m != "GET" && m != "HEAD" && m != "OPTIONS" {
			d.reset()
			return
		}
		d.pending[toolUseID] = "http_request:" + canonicalJSON(inputJSON)
		return
	}
	if readOnlyProbeTools[toolName] {
		d.pending[toolUseID] = toolName + ":" + canonicalJSON(inputJSON)
		return
	}
	if pollPreserveTool(toolName) {
		return
	}
	d.reset()
}

func pollPreserveTool(name string) bool {
	switch name {
	case "memory_search", "node_detail", "graph_overview", "task_brief", "lease_status", "wait_for_lease":
		return true
	}
	return strings.HasPrefix(name, "list_") || strings.HasPrefix(name, "get_")
}

func canonicalJSON(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return s
	}
	return string(b)
}

// onToolResult returns true when the finished call is the last of a degenerate
// streak: identical call signatures returning identical output. The streak
// count covers both the sleep-gated pattern (call, sleep, call, ...) and the
// fast back-to-back pattern with no sleeps at all. Streaks are kept per
// signature so a different probe or a control call does not hide a repeat.
func (d *pollLoopDetector) onToolResult(toolUseID, output string, isError bool) bool {
	if d == nil {
		return false
	}
	sig, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok || isError {
		return false
	}
	normOut := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	h := sha256.Sum256([]byte(normOut))
	respHash := hex.EncodeToString(h[:])
	st := d.streaks[sig]
	if st != nil && st.respHash == respHash {
		st.repeats++
		threshold := pollLoopRepeatThresholdNoSleep
		if d.sawSleep {
			threshold = pollLoopRepeatThreshold
			d.sawSleep = false
		}
		return st.repeats >= threshold
	}
	d.streaks[sig] = &pollStreak{respHash: respHash, repeats: 1}
	d.sawSleep = false
	return false
}

func (d *pollLoopDetector) reset() {
	d.streaks = map[string]*pollStreak{}
	d.sawSleep = false
}
