// Package codegraph provides a lightweight read-only workspace source index
// (JS/TS, Go, Python, PHP, Java, Ruby, C/C++) for symbols, callers/callees,
// route declarations and dangerous sinks. No network, no writes.
package codegraph

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Symbol struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Language  string `json:"language"`
	Signature string `json:"signature,omitempty"`
}

type Call struct {
	Caller     string `json:"caller,omitempty"`
	CallerFile string `json:"caller_file"`
	CallerLine int    `json:"caller_line,omitempty"`
	Callee     string `json:"callee"`
	Line       int    `json:"line"`
	Language   string `json:"language"`
}

type Route struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Handler  string `json:"handler,omitempty"`
	Language string `json:"language"`
}

type Sink struct {
	Name     string `json:"name"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Language string `json:"language"`
	Snippet  string `json:"snippet"`
}

type Index struct {
	Root    string   `json:"root"`
	Files   []string `json:"files"`
	Symbols []Symbol `json:"symbols"`
	Calls   []Call   `json:"calls"`
	Routes  []Route  `json:"routes"`
	Sinks   []Sink   `json:"sinks"`
}

const (
	maxFiles     = 5000
	maxFileBytes = 2 << 20
)

var langByExt = map[string]string{
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".ts": "typescript", ".tsx": "typescript",
	".go": "go", ".py": "python", ".php": "php", ".java": "java", ".rb": "ruby",
	".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".next": true, "dist": true,
	"build": true, "target": true, "out": true, ".venv": true, "venv": true, "__pycache__": true,
	".idea": true, ".vscode": true,
}

type linePattern struct {
	re   *regexp.Regexp
	kind string
}

var symbolPatterns = map[string][]linePattern{
	"go": {
		{regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(`), "function"},
		{regexp.MustCompile(`^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)`), "type"},
	},
	"javascript": {
		{regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`), "function"},
		{regexp.MustCompile(`^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\()`), "function"},
		{regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][\w$]*)`), "class"},
		{regexp.MustCompile(`^\s+(?:static\s+)?(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{`), "method"},
	},
	"typescript": {
		{regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`), "function"},
		{regexp.MustCompile(`^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\()`), "function"},
		{regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)`), "class"},
		{regexp.MustCompile(`^\s*(?:public|private|protected|static|async|\s)*\s*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^={]+)?\s*\{`), "method"},
	},
	"python": {
		{regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`), "function"},
		{regexp.MustCompile(`^\s*class\s+([A-Za-z_]\w*)`), "class"},
	},
	"php": {
		{regexp.MustCompile(`^\s*(?:public|private|protected|static|\s)*function\s+([A-Za-z_]\w*)\s*\(`), "function"},
		{regexp.MustCompile(`^\s*(?:abstract\s+|final\s+)?class\s+([A-Za-z_]\w*)`), "class"},
	},
	"java": {
		{regexp.MustCompile(`^\s*(?:public|private|protected|static|final|synchronized|\s)+[\w<>\[\], ?]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws [^{]+)?\{`), "method"},
		{regexp.MustCompile(`^\s*(?:public\s+|private\s+|protected\s+|abstract\s+|final\s+)*(?:class|interface|enum)\s+([A-Za-z_]\w*)`), "type"},
	},
	"ruby": {
		{regexp.MustCompile(`^\s*def\s+([A-Za-z_]\w*[!?=]?)`), "function"},
		{regexp.MustCompile(`^\s*(?:class|module)\s+([A-Za-z_]\w*)`), "type"},
	},
	"c": {
		{regexp.MustCompile(`^\s*(?:static\s+|inline\s+|extern\s+)*[A-Za-z_][\w\s\*]*\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{`), "function"},
		{regexp.MustCompile(`^\s*(?:typedef\s+)?(?:struct|enum|union)\s+([A-Za-z_]\w*)`), "type"},
	},
	"cpp": {
		{regexp.MustCompile(`^\s*(?:static\s+|inline\s+|virtual\s+|explicit\s+)*[A-Za-z_][\w:<>~\*&\s]*\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?\{`), "function"},
		{regexp.MustCompile(`^\s*(?:class|struct|enum)\s+([A-Za-z_]\w*)`), "type"},
	},
}

var callRe = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*\(`)

var sinkRe = regexp.MustCompile(`(?i)\b(exec|execSync|spawn|spawnSync|system|popen|shell_exec|passthru|eval|runtime\.exec|ProcessBuilder|subprocess\.(?:run|call|Popen)|os\.system|child_process|db\.Query|db\.Exec|\.Query\(|\.Exec\(|query\(|rawQuery|readFile|readFileSync|open\(|requests\.(?:get|post)|urllib\.request|http\.Get|http\.Post|curl_exec|file_get_contents|unserialize|pickle\.loads|yaml\.load|setInnerHTML|dangerouslySetInnerHTML|document\.write)\b`)

var routePatterns = []struct {
	re      *regexp.Regexp
	methodI int
	pathI   int
}{{
	regexp.MustCompile("(?i)\\b(?:app|router|server|api)\\.(get|post|put|patch|delete|head|options|all)\\(\\s*['\"`]([^'\"`]+)"), 1, 2,
}, {
	regexp.MustCompile(`(?i)@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)`), 1, 2,
}, {
	regexp.MustCompile(`(?i)@(?:app|router|bp)\.route\(\s*['"]([^'"]+)['"](?:[^)]*methods\s*=\s*\[([^\]]+)\])?`), 0, 1,
}, {
	regexp.MustCompile(`\b(?:r|router|e|app|mux|http)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|HandleFunc)\(\s*"([^"]+)"`), 1, 2,
}, {
	regexp.MustCompile(`(?i)@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*)?"([^"]+)"`), 1, 2,
}, {
	regexp.MustCompile(`(?i)Route::(get|post|put|patch|delete|options)\(\s*['"]([^'"]+)`), 1, 2,
}, {
	regexp.MustCompile(`(?i)^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)`), 1, 2,
}}

// IndexWorkspace walks root and builds a deterministic read-only index.
func IndexWorkspace(root string) (*Index, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil, fmt.Errorf("codegraph: root is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("codegraph: root is not a directory")
	}
	idx := &Index{Root: abs}
	err = filepath.WalkDir(abs, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != abs && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".") && d.Name() != ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if len(idx.Files) >= maxFiles {
			return filepath.SkipAll
		}
		lang := langByExt[strings.ToLower(filepath.Ext(d.Name()))]
		if lang == "" {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxFileBytes {
			return nil
		}
		rel, _ := filepath.Rel(abs, path)
		rel = filepath.ToSlash(rel)
		if err := indexFile(idx, rel, path, lang); err != nil {
			return nil
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(idx.Symbols, func(i, j int) bool {
		if idx.Symbols[i].File != idx.Symbols[j].File {
			return idx.Symbols[i].File < idx.Symbols[j].File
		}
		return idx.Symbols[i].Line < idx.Symbols[j].Line
	})
	sort.SliceStable(idx.Routes, func(i, j int) bool {
		if idx.Routes[i].File != idx.Routes[j].File {
			return idx.Routes[i].File < idx.Routes[j].File
		}
		return idx.Routes[i].Line < idx.Routes[j].Line
	})
	sort.SliceStable(idx.Sinks, func(i, j int) bool {
		if idx.Sinks[i].File != idx.Sinks[j].File {
			return idx.Sinks[i].File < idx.Sinks[j].File
		}
		return idx.Sinks[i].Line < idx.Sinks[j].Line
	})
	return idx, nil
}

func indexFile(idx *Index, rel, path, lang string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	idx.Files = append(idx.Files, rel)
	var lines []string
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 64<<10), 1<<20)
	for scan.Scan() {
		lines = append(lines, scan.Text())
	}
	if err := scan.Err(); err != nil {
		return err
	}
	var fileSyms []Symbol
	for i, line := range lines {
		lineNo := i + 1
		trim := strings.TrimSpace(line)
		for _, p := range symbolPatterns[lang] {
			if m := p.re.FindStringSubmatch(line); len(m) >= 2 {
				name := m[1]
				if isKeyword(name) {
					continue
				}
				fileSyms = append(fileSyms, Symbol{Name: name, Kind: p.kind, File: rel, Line: lineNo, Language: lang, Signature: strings.TrimSpace(line)})
				break
			}
		}
		for _, rp := range routePatterns {
			if m := rp.re.FindStringSubmatch(trim); len(m) > 0 {
				method := "GET"
				if rp.methodI > 0 && len(m) > rp.methodI {
					method = strings.ToUpper(m[rp.methodI])
				} else if strings.TrimSpace(trim) != "" {
					method = "GET"
				}
				routePath := ""
				if rp.pathI < len(m) {
					routePath = m[rp.pathI]
				}
				if routePath != "" && !strings.HasPrefix(routePath, "http") {
					idx.Routes = append(idx.Routes, Route{Method: method, Path: routePath, File: rel, Line: lineNo, Language: lang})
				}
				break
			}
		}
		if m := sinkRe.FindStringSubmatch(line); len(m) >= 2 {
			snippet := strings.TrimSpace(line)
			if len(snippet) > 240 {
				snippet = snippet[:240]
			}
			idx.Sinks = append(idx.Sinks, Sink{Name: m[1], File: rel, Line: lineNo, Language: lang, Snippet: snippet})
		}
	}
	// Estimate symbol end lines then extract calls per enclosing symbol.
	for i := range fileSyms {
		start := fileSyms[i].Line
		end := len(lines)
		for j := i + 1; j < len(fileSyms); j++ {
			if fileSyms[j].Line > start {
				end = fileSyms[j].Line - 1
				break
			}
		}
		if lang == "python" || lang == "ruby" {
			for l := start; l < end && l < len(lines); l++ {
				ln := lines[l]
				if strings.TrimSpace(ln) == "" {
					continue
				}
				indent := len(ln) - len(strings.TrimLeft(ln, " \t"))
				if l > start && indent <= 0 {
					end = l
					break
				}
			}
		}
		for l := start; l <= end && l <= len(lines); l++ {
			line := lines[l-1]
			for _, m := range callRe.FindAllStringSubmatch(line, -1) {
				if len(m) < 2 {
					continue
				}
				callee := m[1]
				if callee == "" || isKeyword(callee) || callee == fileSyms[i].Name {
					continue
				}
				idx.Calls = append(idx.Calls, Call{Caller: fileSyms[i].Name, CallerFile: rel, CallerLine: start, Callee: callee, Line: l, Language: lang})
			}
		}
	}
	idx.Symbols = append(idx.Symbols, fileSyms...)
	return nil
}

func isKeyword(s string) bool {
	switch strings.ToLower(s) {
	case "if", "for", "while", "switch", "catch", "return", "function", "def", "class", "new", "sizeof", "typeof", "func", "go", "defer", "select", "case", "elif", "else", "with", "assert", "print", "main":
		return true
	}
	return false
}

// Query runs one read-only query action: symbols | callers | callees | routes | sinks.
func (idx *Index) Query(action, query string, limit int) (any, error) {
	if idx == nil {
		return nil, fmt.Errorf("codegraph: nil index")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := strings.ToLower(strings.TrimSpace(query))
	match := func(s string) bool { return q == "" || strings.Contains(strings.ToLower(s), q) }
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "symbols":
		out := []Symbol{}
		for _, s := range idx.Symbols {
			if match(s.Name) || match(s.File) {
				out = append(out, s)
				if len(out) >= limit {
					break
				}
			}
		}
		return out, nil
	case "callers":
		out := []Call{}
		for _, c := range idx.Calls {
			if match(c.Callee) || q == "" && match(c.Callee) {
				out = append(out, c)
				if len(out) >= limit {
					break
				}
			}
		}
		return out, nil
	case "callees":
		out := []Call{}
		for _, c := range idx.Calls {
			if match(c.Caller) || match(c.CallerFile) {
				out = append(out, c)
				if len(out) >= limit {
					break
				}
			}
		}
		return out, nil
	case "routes":
		out := []Route{}
		for _, r := range idx.Routes {
			if match(r.Path) || match(r.Method) || match(r.File) {
				out = append(out, r)
				if len(out) >= limit {
					break
				}
			}
		}
		return out, nil
	case "sinks":
		out := []Sink{}
		for _, s := range idx.Sinks {
			if match(s.Name) || match(s.File) || match(s.Snippet) {
				out = append(out, s)
				if len(out) >= limit {
					break
				}
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("codegraph: action must be symbols, callers, callees, routes, or sinks")
	}
}

// QueryWorkspace indexes root and runs one query.
func QueryWorkspace(root, action, query string, limit int) (any, error) {
	idx, err := IndexWorkspace(root)
	if err != nil {
		return nil, err
	}
	return idx.Query(action, query, limit)
}
