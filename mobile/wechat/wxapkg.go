// Package wechat handles WeChat Mini-Program artifacts: safe wxapkg unpacking,
// quality gates, endpoint/secret/cloud-environment extraction and A/B
// authorization test planning.
package wechat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	wxapkgHeaderSize = 18
	wxapkgFirstMark  = 0xBE
	wxapkgLastMark   = 0xED

	MaxPackageBytes = 256 << 20
	MaxFileCount    = 20000
	MaxFileBytes    = 32 << 20
	MaxTotalBytes   = 128 << 20
)

// FileEntry is one file record from a wxapkg index.
type FileEntry struct {
	Name   string `json:"name"`
	Offset uint32 `json:"offset"`
	Size   uint32 `json:"size"`
}

// Header is the 18-byte wxapkg header.
type Header struct {
	Info1       uint32 `json:"info1"`
	IndexLength uint32 `json:"index_length"`
	BodyLength  uint32 `json:"body_length"`
	FileCount   uint32 `json:"file_count"`
}

// Package is a parsed wxapkg archive. The source bytes stay with the caller so
// extraction can stay read-only unless Unpack is called.
type Package struct {
	Header Header      `json:"header"`
	Files  []FileEntry `json:"files"`
	Size   int         `json:"size"`
}

// ParseHeader reads only the fixed wxapkg header.
func ParseHeader(data []byte) (Header, error) {
	if len(data) < wxapkgHeaderSize {
		return Header{}, errors.New("wxapkg: file is shorter than the 18-byte header")
	}
	if data[0] != wxapkgFirstMark {
		return Header{}, fmt.Errorf("wxapkg: bad first mark 0x%02x (want 0xBE)", data[0])
	}
	if data[13] != wxapkgLastMark {
		return Header{}, fmt.Errorf("wxapkg: bad last mark 0x%02x (want 0xED)", data[13])
	}
	return Header{
		Info1:       binary.BigEndian.Uint32(data[1:5]),
		IndexLength: binary.BigEndian.Uint32(data[5:9]),
		BodyLength:  binary.BigEndian.Uint32(data[9:13]),
		FileCount:   binary.BigEndian.Uint32(data[14:18]),
	}, nil
}

// Parse validates the header and index of one wxapkg buffer. It bounds the
// file count and every entry range; path safety is reported by QualityCheck and
// enforced by Unpack.
func Parse(data []byte) (*Package, error) {
	h, err := ParseHeader(data)
	if err != nil {
		return nil, err
	}
	if h.FileCount == 0 {
		return nil, errors.New("wxapkg: package has no files")
	}
	if h.FileCount > MaxFileCount {
		return nil, fmt.Errorf("wxapkg: %d files exceeds the %d file limit", h.FileCount, MaxFileCount)
	}
	indexEnd := int64(wxapkgHeaderSize) + int64(h.IndexLength)
	if indexEnd > int64(len(data)) {
		return nil, fmt.Errorf("wxapkg: index length %d runs past the %d-byte file", h.IndexLength, len(data))
	}
	if h.BodyLength > 0 {
		if int64(wxapkgHeaderSize)+int64(h.IndexLength)+int64(h.BodyLength) > int64(len(data)) {
			return nil, fmt.Errorf("wxapkg: body length %d runs past the %d-byte file", h.BodyLength, len(data))
		}
	}
	bodyStart := indexEnd
	entries := make([]FileEntry, 0, h.FileCount)
	cursor := wxapkgHeaderSize
	var total int64
	for i := uint32(0); i < h.FileCount; i++ {
		if cursor+4 > len(data) {
			return nil, fmt.Errorf("wxapkg: index entry %d name length is truncated", i)
		}
		nameLen := int64(binary.BigEndian.Uint32(data[cursor : cursor+4]))
		cursor += 4
		if nameLen <= 0 || nameLen > 4096 || int64(cursor)+nameLen > int64(len(data)) {
			return nil, fmt.Errorf("wxapkg: index entry %d has an invalid name length %d", i, nameLen)
		}
		name := string(data[cursor : int64(cursor)+nameLen])
		cursor += int(nameLen)
		if cursor+8 > len(data) {
			return nil, fmt.Errorf("wxapkg: index entry %d offset/size is truncated", i)
		}
		off := binary.BigEndian.Uint32(data[cursor : cursor+4])
		sz := binary.BigEndian.Uint32(data[cursor+4 : cursor+8])
		cursor += 8
		if int64(cursor) > indexEnd {
			return nil, fmt.Errorf("wxapkg: index entries exceed the declared index length")
		}
		if int64(sz) > MaxFileBytes {
			return nil, fmt.Errorf("wxapkg: file %q is %d bytes, over the %d byte per-file limit", name, sz, MaxFileBytes)
		}
		if sz > 0 {
			if int64(off) < bodyStart {
				return nil, fmt.Errorf("wxapkg: file %q offset %d points inside the header/index", name, off)
			}
			if int64(off)+int64(sz) > int64(len(data)) {
				return nil, fmt.Errorf("wxapkg: file %q range %d+%d runs past the %d-byte file", name, off, sz, len(data))
			}
		}
		total += int64(sz)
		if total > MaxTotalBytes {
			return nil, fmt.Errorf("wxapkg: uncompressed total exceeds the %d byte limit", MaxTotalBytes)
		}
		entries = append(entries, FileEntry{Name: name, Offset: off, Size: sz})
	}
	return &Package{Header: h, Files: entries, Size: len(data)}, nil
}

// ReadFile returns the bytes of one entry from the package buffer.
func (p *Package) ReadFile(data []byte, e FileEntry) []byte {
	end := int64(e.Offset) + int64(e.Size)
	if int64(e.Offset) < 0 || end > int64(len(data)) || end < int64(e.Offset) {
		return nil
	}
	return data[e.Offset:end]
}

// SafeRelativeName validates a wxapkg entry name and returns a clean slash
// path relative to the extraction root. Leading slashes (common in wxapkg
// names) are stripped; "..", absolute/drive paths, backslashes and control
// characters are rejected.
func SafeRelativeName(name string) (string, error) {
	if strings.ContainsRune(name, 0) {
		return "", errors.New("wxapkg: file name contains NUL")
	}
	if strings.ContainsAny(name, "\r\n") {
		return "", errors.New("wxapkg: file name contains a newline")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("wxapkg: file name %q contains a control character", name)
		}
	}
	n := strings.ReplaceAll(name, "\\", "/")
	n = strings.TrimLeft(n, "/")
	if n == "" {
		return "", fmt.Errorf("wxapkg: empty file name %q", name)
	}
	parts := strings.Split(n, "/")
	clean := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", fmt.Errorf("wxapkg: file name %q contains path traversal", name)
		}
		if strings.Contains(part, ":") {
			return "", fmt.Errorf("wxapkg: file name %q contains a drive or colon component", name)
		}
		clean = append(clean, part)
	}
	if len(clean) == 0 {
		return "", fmt.Errorf("wxapkg: empty file name %q", name)
	}
	rel := path.Join(clean...)
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", fmt.Errorf("wxapkg: file name %q is not a local path", name)
	}
	return rel, nil
}

// Check describes one quality-gate check.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// QualityReport is the structural and content quality gate for a package.
type QualityReport struct {
	Valid           bool     `json:"valid"`
	Passed          bool     `json:"passed"`
	Checks          []Check  `json:"checks"`
	Issues          []string `json:"issues,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	FileCount       int      `json:"file_count"`
	TotalBytes      int64    `json:"total_bytes"`
	SuspiciousPaths []string `json:"suspicious_paths,omitempty"`
	HasAppConfig    bool     `json:"has_app_config"`
	HasAppService   bool     `json:"has_app_service"`
}

var miniProgramEntryNames = map[string]bool{
	"app-config.json": true,
	"app-service.js":  true,
	"app-view.js":     true,
	"page-frame.js":   true,
	"page-frame.html": true,
}

func isTextLikeMiniProgramExt(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".json", ".wxml", ".wxss", ".xml", ".html", ".css":
		return true
	}
	return false
}

// QualityCheck validates paths, size bounds and the expected compiled
// Mini-Program markers. A package with traversal entries fails the gate.
func QualityCheck(pkg *Package) *QualityReport {
	r := &QualityReport{Valid: pkg != nil, FileCount: 0, TotalBytes: 0}
	if pkg == nil {
		r.Issues = append(r.Issues, "package could not be parsed")
		r.Checks = append(r.Checks, Check{Name: "parse", Passed: false, Detail: "package could not be parsed"})
		return r
	}
	r.FileCount = len(pkg.Files)
	r.TotalBytes = int64(pkg.Size)
	seen := map[string]bool{}
	hasEntry := false
	hasContent := false
	pathsOK := true
	for _, f := range pkg.Files {
		rel, err := SafeRelativeName(f.Name)
		if err != nil {
			pathsOK = false
			r.SuspiciousPaths = append(r.SuspiciousPaths, f.Name)
			r.Issues = append(r.Issues, err.Error())
			continue
		}
		if seen[rel] {
			pathsOK = false
			r.Issues = append(r.Issues, fmt.Sprintf("duplicate entry %q", rel))
		}
		seen[rel] = true
		base := path.Base(rel)
		if miniProgramEntryNames[strings.ToLower(base)] {
			hasEntry = true
		}
		if strings.HasPrefix(rel, "pages/") || strings.HasPrefix(rel, "_pages/") || isTextLikeMiniProgramExt(rel) {
			hasContent = true
		}
		if base == "app-config.json" {
			r.HasAppConfig = true
		}
		if base == "app-service.js" {
			r.HasAppService = true
		}
	}
	add := func(name string, ok bool, detail string) {
		r.Checks = append(r.Checks, Check{Name: name, Passed: ok, Detail: detail})
		if !ok && detail != "" {
			r.Issues = append(r.Issues, detail)
		}
	}
	add("has_files", r.FileCount > 0, "package contains no files")
	add("safe_paths", pathsOK, "one or more entry paths are unsafe or duplicate")
	add("has_miniprogram_entry", hasEntry || hasContent, "no app-config.json, app-service.js, page-frame or page source found")
	add("size_bounded", r.TotalBytes > 0 && r.TotalBytes <= MaxTotalBytes, "package size is outside bounds")
	if !r.HasAppConfig && !r.HasAppService {
		r.Warnings = append(r.Warnings, "neither app-config.json nor app-service.js was found")
	}
	r.Passed = len(r.Issues) == 0
	for _, c := range r.Checks {
		if !c.Passed {
			r.Passed = false
		}
	}
	sort.Strings(r.SuspiciousPaths)
	return r
}

// UnpackResult summarizes one safe extraction.
type UnpackResult struct {
	Dir        string         `json:"dir"`
	FileCount  int            `json:"file_count"`
	TotalBytes int64          `json:"total_bytes"`
	Files      []string       `json:"files"`
	Quality    *QualityReport `json:"quality"`
	Package    Header         `json:"package"`
}

// Unpack reads a wxapkg from r (bounded by MaxPackageBytes), validates every
// entry and writes it beneath destDir. No entry can escape destDir: names with
// "..", absolute paths, drive prefixes, NUL/control characters or duplicates
// are refused, and writes run through an os.Root.
func Unpack(r io.Reader, destDir string) (*UnpackResult, error) {
	limited := io.LimitReader(r, MaxPackageBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("wxapkg: read: %w", err)
	}
	if len(data) > MaxPackageBytes {
		return nil, fmt.Errorf("wxapkg: file exceeds the %d byte limit", MaxPackageBytes)
	}
	return UnpackBytes(data, destDir)
}

// UnpackBytes unpacks an in-memory wxapkg buffer into destDir.
func UnpackBytes(data []byte, destDir string) (*UnpackResult, error) {
	if strings.TrimSpace(destDir) == "" {
		return nil, errors.New("wxapkg: destination directory is required")
	}
	pkg, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, fmt.Errorf("wxapkg: create destination: %w", err)
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, fmt.Errorf("wxapkg: open destination: %w", err)
	}
	defer root.Close()

	res := &UnpackResult{Dir: destDir, FileCount: 0, Quality: QualityCheck(pkg), Package: pkg.Header}
	seen := map[string]bool{}
	var total int64
	for _, e := range pkg.Files {
		rel, err := SafeRelativeName(e.Name)
		if err != nil {
			return nil, err
		}
		if seen[rel] {
			return nil, fmt.Errorf("wxapkg: duplicate entry %q", rel)
		}
		seen[rel] = true
		osRel := filepath.FromSlash(rel)
		if dir := filepath.Dir(osRel); dir != "." {
			if err := root.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("wxapkg: create %q: %w", dir, err)
			}
		}
		f, err := root.OpenFile(osRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return nil, fmt.Errorf("wxapkg: create %q: %w", rel, err)
		}
		content := pkg.ReadFile(data, e)
		if int64(len(content)) != int64(e.Size) {
			f.Close()
			return nil, fmt.Errorf("wxapkg: entry %q range is outside the file", rel)
		}
		_, werr := f.Write(content)
		cerr := f.Close()
		if werr != nil {
			return nil, fmt.Errorf("wxapkg: write %q: %w", rel, werr)
		}
		if cerr != nil {
			return nil, fmt.Errorf("wxapkg: write %q: %w", rel, cerr)
		}
		res.Files = append(res.Files, rel)
		res.FileCount++
		total += int64(e.Size)
	}
	res.TotalBytes = total
	sort.Strings(res.Files)
	return res, nil
}

// InspectReport is the output of the inspect operation.
type InspectReport struct {
	Header  Header         `json:"header"`
	Size    int            `json:"size"`
	Files   []string       `json:"files"`
	Total   int            `json:"file_count"`
	Quality *QualityReport `json:"quality"`
}

// Inspect parses a wxapkg and runs the quality gate without writing files.
func Inspect(data []byte) (*InspectReport, error) {
	pkg, err := Parse(data)
	if err != nil {
		rep := &InspectReport{Quality: &QualityReport{Valid: false, Passed: false, Checks: []Check{{
			Name: "parse", Passed: false, Detail: err.Error(),
		}}, Issues: []string{err.Error()}}}
		return rep, err
	}
	names := make([]string, 0, len(pkg.Files))
	for _, f := range pkg.Files {
		if rel, err := SafeRelativeName(f.Name); err == nil {
			names = append(names, rel)
		} else {
			names = append(names, f.Name)
		}
	}
	sort.Strings(names)
	return &InspectReport{
		Header: pkg.Header, Size: len(data), Files: names, Total: len(pkg.Files), Quality: QualityCheck(pkg),
	}, nil
}
