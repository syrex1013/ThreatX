package wechat

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maxScanFileBytes    = 4 << 20
	maxAnalyzeTotal     = 64 << 20
	maxAnalyzeFiles     = 10000
	maxEndpoints        = 1000
	maxSecrets          = 500
	maxCloudEnvs        = 200
	maxFieldLength      = 2048
)

// Endpoint is one extracted absolute URL or relative API path.
type Endpoint struct {
	Kind   string `json:"kind"` // url | path
	URL    string `json:"url,omitempty"`
	Path   string `json:"path,omitempty"`
	Method string `json:"method,omitempty"`
	Source string `json:"source,omitempty"`
}

// SecretFinding is a secret-pattern hit with a redacted value. The raw value is
// never returned or stored.
type SecretFinding struct {
	Kind     string `json:"kind"`
	Redacted string `json:"redacted"`
	Source   string `json:"source"`
	Line     int    `json:"line,omitempty"`
}

// CloudEnvironment is a detected cloud environment id, storage host or cloud
// function reference.
type CloudEnvironment struct {
	Provider   string `json:"provider"`
	Kind       string `json:"kind"` // env_id | cloud_function | storage_host
	Identifier string `json:"identifier"`
	Source     string `json:"source,omitempty"`
}

// ExtractionReport aggregates all static extraction results.
type ExtractionReport struct {
	Endpoints         []Endpoint          `json:"endpoints"`
	Secrets           []SecretFinding     `json:"secrets"`
	CloudEnvironments []CloudEnvironment  `json:"cloud_environments"`
	FilesScanned      int                 `json:"files_scanned"`
	BytesScanned      int64               `json:"bytes_scanned"`
	SkippedFiles      int                 `json:"skipped_files,omitempty"`
	Truncated         bool                `json:"truncated"`
}

var (
	urlRe = regexp.MustCompile(`https?://[^\s"'<>\\\x60]+`)
	// Quoted relative API-like paths with at least two path segments.
	quotedPathRe = regexp.MustCompile(`["'](/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_.\-]+)+/?)["']`)

	genericSecretRe = regexp.MustCompile(`(?i)\b(api[_-]?key|app[_-]?secret|secret[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|pwd|authorization|token)\b\s*[:=]\s*["']?([^"'\s,;}{]{4,200})`)
	bearerRe        = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/\-=]{12,})`)
	privateKeyRe    = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	awsKeyRe        = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	tencentIDRe     = regexp.MustCompile(`\bAKID[0-9A-Za-z]{13,}\b`)
	aliyunKeyRe     = regexp.MustCompile(`\bLTAI[0-9A-Za-z]{12,}\b`)
	githubTokenRe   = regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)
	jwtRe           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)

	cloudEnvRe       = regexp.MustCompile(`(?i)\benv(?:id)?\s*[:=]\s*["']([A-Za-z0-9][A-Za-z0-9_-]{1,40})["']`)
	cloudFunctionRe  = regexp.MustCompile(`(?i)wx\.cloud\.callFunction\s*\(\s*\{[^}]{0,200}?name\s*:\s*["']([^"']{1,80})["']`)
)

var staticAssetExt = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".wxss": true, ".wxml": true,
	".json": true, ".map": true, ".ttf": true, ".woff": true, ".woff2": true,
	".mp4": true, ".mp3": true,
}

// RedactSecret masks a secret value so its plaintext never leaves the scanner.
func RedactSecret(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	switch {
	case len(s) <= 4:
		return "***"
	case len(s) <= 9:
		return s[:2] + "***" + s[len(s)-1:]
	default:
		return s[:3] + "***" + s[len(s)-2:]
	}
}

func trimURLSuffix(s string) string {
	for len(s) > 0 && strings.ContainsRune(".,;:!?)]}", rune(s[len(s)-1])) {
		s = s[:len(s)-1]
	}
	return s
}

func normalizeEndpointURL(raw string) (string, bool) {
	raw = trimURLSuffix(strings.TrimSpace(raw))
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	if u.User != nil {
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(u.User.Username(), "***")
		}
	}
	if len(u.String()) > maxFieldLength {
		return "", false
	}
	return u.String(), true
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func extractEndpointsFromContent(content []byte, source string, rep *ExtractionReport) {
	text := string(content)
	seen := map[string]bool{}
	for _, e := range rep.Endpoints {
		if e.Kind == "url" {
			seen["u:"+e.URL] = true
		} else {
			seen["p:"+e.Path] = true
		}
	}
	addURL := func(raw string) {
		if norm, ok := normalizeEndpointURL(raw); ok && !seen["u:"+norm] && len(rep.Endpoints) < maxEndpoints {
			seen["u:"+norm] = true
			rep.Endpoints = append(rep.Endpoints, Endpoint{Kind: "url", URL: norm, Source: source})
		}
	}
	for _, m := range urlRe.FindAllString(text, -1) {
		addURL(m)
	}
	for _, m := range quotedPathRe.FindAllStringSubmatch(text, -1) {
		p := m[1]
		if len(p) > 160 || staticAssetExt[strings.ToLower(path.Ext(p))] {
			continue
		}
		if !seen["p:"+p] && len(rep.Endpoints) < maxEndpoints {
			seen["p:"+p] = true
			rep.Endpoints = append(rep.Endpoints, Endpoint{Kind: "path", Path: p, Source: source})
		}
	}
	for _, e := range rep.Endpoints {
		if e.Kind == "url" {
			addCloudHostFromURL(e.URL, e.Source, rep)
		}
	}
}

func addSecret(kind, rawValue, source string, line int, rep *ExtractionReport, seen map[string]bool) {
	red := RedactSecret(rawValue)
	if red == "" || red == "***" && len(strings.TrimSpace(rawValue)) == 0 {
		return
	}
	key := kind + "|" + source + "|" + red
	if seen[key] || len(rep.Secrets) >= maxSecrets {
		return
	}
	seen[key] = true
	f := SecretFinding{Kind: kind, Redacted: red, Source: source}
	if line > 0 {
		f.Line = line
	}
	rep.Secrets = append(rep.Secrets, f)
}

func lineAt(text string, index int) int {
	if index <= 0 {
		return 1
	}
	return 1 + strings.Count(text[:min(index, len(text))], "\n")
}

func extractSecretsFromContent(content []byte, source string, rep *ExtractionReport, seen map[string]bool) {
	text := string(content)
	for _, loc := range genericSecretRe.FindAllStringSubmatchIndex(text, -1) {
		kind := strings.ToLower(strings.ReplaceAll(text[loc[2]:loc[3]], "-", "_"))
		val := text[loc[4]:loc[5]]
		addSecret(kind, val, source, lineAt(text, loc[0]), rep, seen)
	}
	for _, loc := range bearerRe.FindAllStringSubmatchIndex(text, -1) {
		addSecret("bearer_token", text[loc[2]:loc[3]], source, lineAt(text, loc[0]), rep, seen)
	}
	for _, m := range privateKeyRe.FindAllStringIndex(text, -1) {
		addSecret("private_key", text[m[0]:m[1]], source, lineAt(text, m[0]), rep, seen)
	}
	for _, re := range []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"aws_access_key", awsKeyRe},
		{"tencent_secret_id", tencentIDRe},
		{"aliyun_access_key", aliyunKeyRe},
		{"github_token", githubTokenRe},
		{"jwt", jwtRe},
	} {
		for _, loc := range re.re.FindAllStringIndex(text, -1) {
			addSecret(re.kind, text[loc[0]:loc[1]], source, lineAt(text, loc[0]), rep, seen)
		}
	}
}

func hasCloudMarkers(lower string) bool {
	for _, m := range []string{"cloud.init", "wx.cloud", "tcb.init", "cloudbase", "cloudfunctionroot"} {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func addCloudHostFromURL(raw, source string, rep *ExtractionReport) {
	host := hostOfURL(raw)
	if host == "" {
		return
	}
	provider := ""
	switch {
	case strings.HasSuffix(host, ".tcb.qcloud.la") || host == "tcb.qcloud.la":
		provider = "tencent-cloudbase"
	case strings.HasSuffix(host, ".myqcloud.com") || strings.HasSuffix(host, ".qcloud.com"):
		provider = "tencent-cloud"
	case strings.HasSuffix(host, ".aliyuncs.com"):
		provider = "aliyun"
	case strings.HasSuffix(host, ".amazonaws.com"):
		provider = "aws"
	case strings.HasSuffix(host, ".myhuaweicloud.com"):
		provider = "huawei-cloud"
	}
	if provider == "" {
		return
	}
	addCloud(rep, CloudEnvironment{Provider: provider, Kind: "storage_host", Identifier: host, Source: source})
}

func addCloud(rep *ExtractionReport, c CloudEnvironment) {
	if c.Identifier == "" || len(rep.CloudEnvironments) >= maxCloudEnvs {
		return
	}
	for _, existing := range rep.CloudEnvironments {
		if existing.Provider == c.Provider && existing.Kind == c.Kind && existing.Identifier == c.Identifier {
			return
		}
	}
	rep.CloudEnvironments = append(rep.CloudEnvironments, c)
}

func extractCloudFromContent(content []byte, source string, rep *ExtractionReport) {
	text := string(content)
	lower := strings.ToLower(text)
	if hasCloudMarkers(lower) {
		for _, m := range cloudEnvRe.FindAllStringSubmatch(text, -1) {
			addCloud(rep, CloudEnvironment{Provider: "wechat-cloudbase", Kind: "env_id", Identifier: m[1], Source: source})
		}
		for _, m := range cloudFunctionRe.FindAllStringSubmatch(text, -1) {
			addCloud(rep, CloudEnvironment{Provider: "wechat-cloudbase", Kind: "cloud_function", Identifier: m[1], Source: source})
		}
	}
}

func looksBinary(content []byte) bool {
	n := min(len(content), 1024)
	return bytes.IndexByte(content[:n], 0) >= 0
}

func analyzeContent(source string, content []byte, rep *ExtractionReport, secretSeen map[string]bool) {
	if len(content) == 0 || looksBinary(content) {
		return
	}
	extractEndpointsFromContent(content, source, rep)
	extractSecretsFromContent(content, source, rep, secretSeen)
	extractCloudFromContent(content, source, rep)
}

// AnalyzePackage extracts endpoints, secrets and cloud environments directly
// from the wxapkg entries without writing them to disk.
func AnalyzePackage(data []byte) (*ExtractionReport, error) {
	pkg, err := Parse(data)
	if err != nil {
		return nil, err
	}
	rep := &ExtractionReport{Endpoints: []Endpoint{}, Secrets: []SecretFinding{}, CloudEnvironments: []CloudEnvironment{}}
	seen := map[string]bool{}
	for _, e := range pkg.Files {
		if rep.FilesScanned >= maxAnalyzeFiles || rep.BytesScanned >= maxAnalyzeTotal {
			rep.Truncated = true
			break
		}
		name := e.Name
		if rel, err := SafeRelativeName(e.Name); err == nil {
			name = rel
		}
		content := pkg.ReadFile(data, e)
		if len(content) > maxScanFileBytes {
			content = content[:maxScanFileBytes]
			rep.Truncated = true
		}
		rep.FilesScanned++
		rep.BytesScanned += int64(len(content))
		analyzeContent(name, content, rep, seen)
	}
	finalizeExtraction(rep)
	return rep, nil
}

// AnalyzeDirectory walks a decoded directory (never following symlinks) and
// extracts endpoints, secrets and cloud environments from text files.
func AnalyzeDirectory(root string) (*ExtractionReport, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	rep := &ExtractionReport{Endpoints: []Endpoint{}, Secrets: []SecretFinding{}, CloudEnvironments: []CloudEnvironment{}}
	seen := map[string]bool{}
	err = filepath.WalkDir(abs, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			rep.SkippedFiles++
			return nil
		}
		if p == abs {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			rep.SkippedFiles++
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			rep.SkippedFiles++
			return nil
		}
		if rep.FilesScanned >= maxAnalyzeFiles || rep.BytesScanned >= maxAnalyzeTotal {
			rep.Truncated = true
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(abs, p)
		if err != nil {
			rep.SkippedFiles++
			return nil
		}
		rel = filepath.ToSlash(rel)
		f, err := os.Open(p)
		if err != nil {
			rep.SkippedFiles++
			return nil
		}
		limit := int64(maxScanFileBytes)
		if rem := int64(maxAnalyzeTotal) - rep.BytesScanned; rem < limit {
			limit = rem
		}
		if limit < 0 {
			limit = 0
		}
		content, rerr := io.ReadAll(io.LimitReader(f, limit+1))
		f.Close()
		if rerr != nil {
			rep.SkippedFiles++
			return nil
		}
		if len(content) > maxScanFileBytes || int64(len(content)) > limit {
			if len(content) > maxScanFileBytes {
				content = content[:maxScanFileBytes]
			}
			rep.Truncated = true
		}
		rep.FilesScanned++
		rep.BytesScanned += int64(len(content))
		analyzeContent(rel, content, rep, seen)
		return nil
	})
	if err != nil {
		return nil, err
	}
	finalizeExtraction(rep)
	return rep, nil
}

func finalizeExtraction(rep *ExtractionReport) {
	if rep.Endpoints == nil {
		rep.Endpoints = []Endpoint{}
	}
	if rep.Secrets == nil {
		rep.Secrets = []SecretFinding{}
	}
	if rep.CloudEnvironments == nil {
		rep.CloudEnvironments = []CloudEnvironment{}
	}
	sort.Slice(rep.Endpoints, func(i, j int) bool {
		a, b := rep.Endpoints[i], rep.Endpoints[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Source < b.Source
	})
	sort.Slice(rep.Secrets, func(i, j int) bool {
		a, b := rep.Secrets[i], rep.Secrets[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Redacted < b.Redacted
	})
	sort.Slice(rep.CloudEnvironments, func(i, j int) bool {
		a, b := rep.CloudEnvironments[i], rep.CloudEnvironments[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Identifier < b.Identifier
	})
}
