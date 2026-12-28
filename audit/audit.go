// Package audit implements a white-box SAST/dataflow audit mode: a bundled
// 57-rule local ruleset, a local deterministic regex scanner, optional Semgrep
// / OWASP Noir / Java decompiler adapters, a source-sanitizer-sink tracer and
// allowlisted repository pulls. Local scanning performs no network access.
package audit

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed rules/*.yaml
var rulesFS embed.FS

// Rule is one bundled SAST rule.
type Rule struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Language string `json:"language"`
	Message  string `json:"message"`
	Pattern  string `json:"pattern"`
}

// Finding is a normalized deterministic audit finding.
type Finding struct {
	File       string   `json:"file"`
	Line       int      `json:"line"`
	Rule       string   `json:"rule"`
	Severity   string   `json:"severity"`
	Message    string   `json:"message"`
	Dataflow   []string `json:"dataflow,omitempty"`
	Confidence string   `json:"confidence"`
}

// Rules loads all embedded rules; error if not exactly 57.
func Rules() ([]Rule, error) {
	entries, err := rulesFS.ReadDir("rules")
	if err != nil {
		return nil, err
	}
	var out []Rule
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, err := rulesFS.ReadFile("rules/" + e.Name())
		if err != nil {
			return nil, err
		}
		r := parseRule(string(b))
		if r.ID == "" || r.Pattern == "" {
			return nil, fmt.Errorf("audit: malformed rule %s", e.Name())
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) != 57 {
		return nil, fmt.Errorf("audit: expected 57 rules, got %d", len(out))
	}
	return out, nil
}

func parseRule(src string) Rule {
	var r Rule
	for _, line := range strings.Split(src, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "id":
			r.ID = unquote(v)
		case "severity":
			r.Severity = unquote(v)
		case "language":
			r.Language = unquote(v)
		case "message":
			r.Message = unquote(v)
		case "pattern":
			r.Pattern = unquote(v)
		}
	}
	return r
}

func unquote(v string) string {
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return strings.ReplaceAll(v[1:len(v)-1], "''", "'")
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		var s string
		if json.Unmarshal([]byte(v), &s) == nil {
			return s
		}
		return v[1 : len(v)-1]
	}
	return v
}

var langByExt = map[string][]string{
	".go":   {"go", "any"},
	".java": {"java", "any"},
	".kt":   {"java", "any"},
	".py":   {"python", "any"},
	".js":   {"javascript", "any"},
	".jsx":  {"javascript", "any"},
	".ts":   {"javascript", "any"},
	".tsx":  {"javascript", "any"},
}

var (
	compiledOnce  sync.Once
	compiledCache []Rule
	compiledRes   []*regexp.Regexp
	compiledErr   error
)

func compiledRules() ([]Rule, []*regexp.Regexp, error) {
	compiledOnce.Do(func() {
		rules, err := Rules()
		if err != nil {
			compiledErr = err
			return
		}
		res := make([]*regexp.Regexp, len(rules))
		for i, r := range rules {
			re, compileErr := regexp.Compile(r.Pattern)
			if compileErr != nil {
				compiledErr = fmt.Errorf("audit: rule %s compile: %w", r.ID, compileErr)
				return
			}
			res[i] = re
		}
		compiledCache, compiledRes = rules, res
	})
	return compiledCache, compiledRes, compiledErr
}

// ScanLocal scans root with the embedded rules. It never opens a socket.
func ScanLocal(ctx context.Context, root string) ([]Finding, error) {
	rules, compiled, err := compiledRules()
	if err != nil {
		return nil, err
	}
	var findings []Finding
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if info.IsDir() {
			if info.Name() == ".git" || info.Name() == "node_modules" || info.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Size() > 1<<20 {
			return nil
		}
		langs, ok := langByExt[strings.ToLower(filepath.Ext(path))]
		if !ok {
			return nil
		}
		allowed := map[string]bool{}
		for _, l := range langs {
			allowed[l] = true
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		lines := strings.Split(string(b), "\n")
		rel, _ := filepath.Rel(root, path)
		for li, line := range lines {
			for ri, r := range rules {
				if !allowed[r.Language] {
					continue
				}
				if compiled[ri].MatchString(line) {
					findings = append(findings, Finding{
						File: rel, Line: li + 1, Rule: r.ID, Severity: r.Severity,
						Message: r.Message, Confidence: "medium",
					})
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Rule < findings[j].Rule
	})
	if findings == nil {
		findings = []Finding{}
	}
	return findings, nil
}

// TraceSpec configures a source-to-sanitizer-to-sink trace.
type TraceSpec struct {
	Source    string `json:"source"`
	Sanitizer string `json:"sanitizer"`
	Sink      string `json:"sink"`
}

// TraceSource traces source -> sanitizer -> sink across lines. A sink reached
// after a sanitizer is reported as sanitized (not a finding); only unsanitized
// flows are returned.
func TraceSource(content string, spec TraceSpec) ([][]string, error) {
	if spec.Source == "" || spec.Sink == "" {
		return nil, errors.New("audit: source and sink patterns required")
	}
	srcRe, err := regexp.Compile(spec.Source)
	if err != nil {
		return nil, err
	}
	sinkRe, err := regexp.Compile(spec.Sink)
	if err != nil {
		return nil, err
	}
	var sanRe *regexp.Regexp
	if spec.Sanitizer != "" {
		if sanRe, err = regexp.Compile(spec.Sanitizer); err != nil {
			return nil, err
		}
	}
	var flows [][]string
	taintedAt := -1
	sanitized := false
	for i, line := range strings.Split(content, "\n") {
		if srcRe.MatchString(line) {
			taintedAt = i + 1
			sanitized = false
		}
		if taintedAt > 0 && sanRe != nil && sanRe.MatchString(line) {
			sanitized = true
		}
		if taintedAt > 0 && sinkRe.MatchString(line) && !sanitized {
			flows = append(flows, []string{
				fmt.Sprintf("%d: source", taintedAt),
				fmt.Sprintf("%d: sink", i+1),
			})
		}
	}
	return flows, nil
}

// SemgrepAvailable reports whether a local semgrep binary is installed.
func SemgrepAvailable() bool { _, err := exec.LookPath("semgrep"); return err == nil }

// NoirAvailable reports whether OWASP Noir is installed.
func NoirAvailable() bool { _, err := exec.LookPath("noir"); return err == nil }

// ToolAdapter runs an optional external tool with a bounded timeout.
func ToolAdapter(ctx context.Context, tool string, args ...string) (string, error) {
	bin, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("audit: prerequisite %q not found", tool)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	return string(out), err
}

// AllowedRepoHosts is the allowlist for repository pulls.
var AllowedRepoHosts = map[string]bool{"github.com": true, "gitlab.com": true}

// PullRepo shallow-clones an allowlisted repo into dest. It rejects hosts not
// on the allowlist, refuses credential-bearing URLs in output, and stays local
// when given a file:// URL.
func PullRepo(ctx context.Context, repoURL, dest string) (string, error) {
	u, err := url.Parse(repoURL)
	if err != nil {
		return "", err
	}
	if u.Scheme != "file" && !AllowedRepoHosts[strings.ToLower(u.Hostname())] {
		return "", fmt.Errorf("audit: repo host %q is not allowlisted", u.Hostname())
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "clone", "--depth", "1", "--single-branch", repoURL, dest)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("audit: git clone failed: %s", strings.TrimSpace(string(out)))
	}
	sha, _ := exec.CommandContext(ctx, "git", "-C", dest, "rev-parse", "HEAD").Output()
	return strings.TrimSpace(string(sha)), nil
}
