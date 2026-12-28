// Package apk wraps external Android reversing tools (jadx, apktool, aapt,
// adb, frida, objection) with availability checks and bounded execution.
package apk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Tool names supported by the pipeline.
var ToolNames = []string{"jadx", "apktool", "aapt", "adb", "frida", "objection"}

// Availability reports which tools exist on PATH.
func Availability() map[string]bool {
	out := map[string]bool{}
	for _, n := range ToolNames {
		_, err := exec.LookPath(n)
		out[n] = err == nil
	}
	return out
}

// Require returns a clear prerequisite error when a tool is missing.
func Require(tool string) error {
	if _, err := exec.LookPath(tool); err != nil {
		return fmt.Errorf("apk: prerequisite %q not found on PATH: %w", tool, err)
	}
	return nil
}

// Run executes a tool with a bounded timeout and captures combined output.
func Run(ctx context.Context, tool string, args ...string) (string, error) {
	bin, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("apk: prerequisite %q not found on PATH", tool)
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err = cmd.Run()
	return buf.String(), err
}

// ParseBadging extracts package metadata from `aapt dump badging` output.
func ParseBadging(output string) map[string]any {
	out := map[string]any{"permissions": []string{}}
	perms := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "package:"):
			kv := parseQuoted(line)
			out["package"] = kv["name"]
			out["version_name"] = kv["versionName"]
			out["version_code"] = kv["versionCode"]
		case strings.HasPrefix(line, "application-label:"):
			out["label"] = strings.Trim(strings.TrimPrefix(line, "application-label:"), "'")
		case strings.HasPrefix(line, "uses-permission:"):
			if v := parseQuoted(line)["name"]; v != "" {
				perms[v] = true
			}
		}
	}
	list := make([]string, 0, len(perms))
	for p := range perms {
		list = append(list, p)
	}
	sort.Strings(list)
	out["permissions"] = list
	return out
}

func parseQuoted(line string) map[string]string {
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(\w+)='([^']*)'`).FindAllStringSubmatch(line, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// ExtractAPIs finds backend URL/endpoint candidates in decoded source text.
var apiRe = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+`)

// ExtractAPIs scans files under root and returns sorted unique URLs and
// endpoint paths, truncated to maxItems.
func ExtractAPIs(root string, maxItems int) ([]string, error) {
	if maxItems <= 0 {
		maxItems = 100
	}
	seen := map[string]bool{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return err
		}
		if info.Size() > 2<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, m := range apiRe.FindAllString(string(b), -1) {
			m = strings.TrimRight(m, ".,')\";")
			seen[m] = true
			if len(seen) >= maxItems {
				return filepath.SkipAll
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out, nil
}

// ManifestInfo summarizes a parsed manifest JSON blob.
type ManifestInfo struct {
	Package     string   `json:"package"`
	Permissions []string `json:"permissions"`
}

// AnalyzeManifest parses apktool's AndroidManifest.xml JSON (or a subset) into
// package + permission list.
func AnalyzeManifest(data []byte) (*ManifestInfo, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	info := &ManifestInfo{}
	root, _ := doc["manifest"].(map[string]any)
	info.Package, _ = root["package"].(string)
	var perms []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if n, ok := x["name"].(string); ok && strings.Contains(n, "permission") {
				perms = append(perms, n)
			}
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(doc)
	sort.Strings(perms)
	info.Permissions = perms
	return info, nil
}

// RepackageSpec describes an apktool build + sign request.
type RepackageSpec struct {
	DecodedDir string `json:"decoded_dir"`
	OutputAPK  string `json:"output_apk"`
}

// BuildRepackageArgs returns the apktool build command arguments.
func BuildRepackageArgs(spec RepackageSpec) ([]string, error) {
	if strings.TrimSpace(spec.DecodedDir) == "" || strings.TrimSpace(spec.OutputAPK) == "" {
		return nil, errors.New("apk: decoded_dir and output_apk are required")
	}
	return []string{"b", spec.DecodedDir, "-o", spec.OutputAPK}, nil
}

// HashFile returns the sha256 hex digest of a file.
func HashFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// DynamicSetup returns the frida/objection commands for a package.
func DynamicSetup(pkg string) ([]string, error) {
	if strings.TrimSpace(pkg) == "" {
		return nil, errors.New("apk: package required")
	}
	return []string{
		"objection -g " + pkg + " explore",
		"frida -U -f " + pkg + " --no-pause",
	}, nil
}
