package evidence

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Capture is one raw HTTP exchange included in an evidence bundle.
type Capture struct {
	Role       string    `json:"role,omitempty"`
	Note       string    `json:"note,omitempty"`
	Method     string    `json:"method,omitempty"`
	URL        string    `json:"url,omitempty"`
	Status     int       `json:"status,omitempty"`
	ReqHead    string    `json:"req_head,omitempty"`
	RespHead   string    `json:"resp_head,omitempty"`
	ReqBody    []byte    `json:"-"`
	RespBody   []byte    `json:"-"`
	CapturedAt time.Time `json:"captured_at,omitempty"`
}

// Screenshot is an optional image artifact.
type Screenshot struct {
	Name        string `json:"name"`
	ContentType string `json:"content_type,omitempty"`
	Data        []byte `json:"-"`
}

// BundleInput describes everything packaged for one finding.
type BundleInput struct {
	FindingID   int64
	Name        string
	Severity    string
	Status      string
	Summary     string
	Evidence    string
	AssetURL    string
	Captures    []Capture
	Screenshots []Screenshot
	Retest      any
	CreatedAt   time.Time
	Key         ed25519.PrivateKey
}

// ManifestEntry records one file's hash and size.
type ManifestEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the signed index embedded in a bundle.
type Manifest struct {
	Version     int             `json:"version"`
	FindingID   int64           `json:"finding_id,omitempty"`
	Name        string          `json:"name,omitempty"`
	Severity    string          `json:"severity,omitempty"`
	Status      string          `json:"status,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	Files       []ManifestEntry `json:"files"`
	Algorithm   string          `json:"algorithm"`
	PublicKey   string          `json:"public_key"`
	Signature   string          `json:"signature,omitempty"`
	ManifestSHA string          `json:"manifest_sha256,omitempty"`
}

// BundleResult is an in-memory signed zip bundle.
type BundleResult struct {
	Zip       []byte
	Manifest  Manifest
	Signature []byte
	PublicKey ed25519.PublicKey
}

type zipFile struct {
	path string
	data []byte
}

// Build creates a signed zip bundle containing finding.md/json, HAR, curl
// replay, raw exchanges, screenshots and retest diff. Ed25519 signature covers
// the canonical manifest manifest (files + metadata).
func Build(in BundleInput) (*BundleResult, error) {
	if in.Key == nil {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		in.Key = priv
	}
	if len(in.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("evidence: invalid Ed25519 private key")
	}
	pub, ok := in.Key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("evidence: derive public key")
	}
	if in.CreatedAt.IsZero() {
		in.CreatedAt = time.Now().UTC()
	}
	files := []zipFile{}
	add := func(path string, data []byte) {
		files = append(files, zipFile{path: path, data: data})
	}
	// Finding representation
	findingDoc := map[string]any{
		"id": in.FindingID, "name": in.Name, "severity": in.Severity, "status": in.Status,
		"summary": in.Summary, "evidence": in.Evidence, "asset_url": in.AssetURL,
		"exported_at": in.CreatedAt.Format(time.RFC3339),
	}
	fj, _ := json.MarshalIndent(findingDoc, "", "  ")
	add("finding.json", fj)
	var md strings.Builder
	fmt.Fprintf(&md, "# %s\n\n- Severity: %s\n- Status: %s\n- Finding ID: %d\n- Exported: %s\n\n%s\n",
		firstNonEmpty(in.Name, "Finding"), firstNonEmpty(in.Severity, "info"), firstNonEmpty(in.Status, "pending"),
		in.FindingID, in.CreatedAt.Format(time.RFC3339), strings.TrimSpace(in.Summary))
	if strings.TrimSpace(in.AssetURL) != "" {
		fmt.Fprintf(&md, "\nAsset: %s\n", in.AssetURL)
	}
	if strings.TrimSpace(in.Evidence) != "" {
		fmt.Fprintf(&md, "\n## Evidence\n\n```\n%s\n```\n", strings.TrimSpace(in.Evidence))
	}
	add("finding.md", []byte(md.String()))

	// Captures + HAR + replay script
	var replay strings.Builder
	replay.WriteString("#!/usr/bin/env bash\nset -euo pipefail\n\n")
	var harEntries []map[string]any
	for i, c := range in.Captures {
		dir := fmt.Sprintf("captures/%02d", i+1)
		if c.ReqHead != "" {
			add(dir+"/request.http", []byte(strings.TrimRight(c.ReqHead, "\r\n")+"\r\n\r\n"+string(c.ReqBody)))
		}
		if c.RespHead != "" {
			add(dir+"/response.http", []byte(strings.TrimRight(c.RespHead, "\r\n")+"\r\n\r\n"+string(c.RespBody)))
		}
		if len(c.ReqBody) > 0 {
			add(dir+"/request.bin", c.ReqBody)
		}
		if len(c.RespBody) > 0 {
			add(dir+"/response.bin", c.RespBody)
		}
		meta, _ := json.MarshalIndent(c, "", "  ")
		add(dir+"/capture.json", meta)
		harEntries = append(harEntries, captureToHAR(c))
		if curl := CurlFromCapture(c); curl != "" {
			fmt.Fprintf(&replay, "# capture %d (%s)\n%s\n\n", i+1, firstNonEmpty(c.URL, "request"), curl)
		}
	}
	if len(in.Captures) > 0 {
		har := map[string]any{"log": map[string]any{
			"version": "1.2", "creator": map[string]string{"name": "ThreatX", "version": "1.0"},
			"entries": harEntries,
		}}
		if b, err := json.MarshalIndent(har, "", "  "); err == nil {
			add("har/evidence.har", b)
		}
		if replay.Len() > 0 {
			add("replay.sh", []byte(replay.String()))
		}
	}
	for i, s := range in.Screenshots {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			name = fmt.Sprintf("screenshot-%02d.png", i+1)
		}
		name = strings.ReplaceAll(strings.ReplaceAll(name, "..", "_"), "/", "_")
		add("screenshots/"+name, s.Data)
	}
	if in.Retest != nil {
		if b, err := json.MarshalIndent(in.Retest, "", "  "); err == nil {
			add("retest-diff.json", b)
		}
	}

	// Manifest + signature
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	manifest := Manifest{
		Version: 1, FindingID: in.FindingID, Name: in.Name, Severity: in.Severity,
		Status: in.Status, CreatedAt: in.CreatedAt.UTC(), Algorithm: "ed25519",
		PublicKey: base64.StdEncoding.EncodeToString(pub),
	}
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		manifest.Files = append(manifest.Files, ManifestEntry{Path: f.path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(f.data))})
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(in.Key, manifestBytes)
	manifest.Signature = base64.StdEncoding.EncodeToString(sig)
	mhash := sha256.Sum256(manifestBytes)
	manifest.ManifestSHA = hex.EncodeToString(mhash[:])
	manifestFinal, _ := json.MarshalIndent(manifest, "", "  ")
	files = append(files, zipFile{path: "manifest.json", data: manifestFinal})
	// Public key PEM for offline verification.
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	files = append(files, zipFile{path: "public-key.pem", data: pemBytes})
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	// Fixed timestamp keeps bundles reproducible.
	modTime := in.CreatedAt.UTC().Truncate(time.Second)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.path, Method: zip.Deflate, Modified: modTime}
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return &BundleResult{Zip: buf.Bytes(), Manifest: manifest, Signature: sig, PublicKey: pub}, nil
}

// VerifyZip verifies the manifest signature and every manifest file hash.
func VerifyZip(data []byte) (*Manifest, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := readAllLimit(rc, 64<<20)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		files[f.Name] = b
	}
	mraw, ok := files["manifest.json"]
	if !ok {
		return nil, errors.New("evidence: manifest.json missing")
	}
	var m Manifest
	if err := json.Unmarshal(mraw, &m); err != nil {
		return nil, fmt.Errorf("evidence: manifest: %w", err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("evidence: invalid public key in manifest")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("evidence: invalid signature encoding")
	}
	copyM := m
	copyM.Signature = ""
	copyM.ManifestSHA = ""
	copyM.Files = nil
	// Manifest bytes signed were marshaled struct JSON with Files populated but empty sig/hash.
	// Rebuild exact struct ordering: Go's encoding/json uses struct field order; construct
	// verification payload by clearing signature fields in the original raw object.
	var rawMap map[string]any
	if err := json.Unmarshal(mraw, &rawMap); err != nil {
		return nil, err
	}
	delete(rawMap, "signature")
	delete(rawMap, "manifest_sha256")
	canon, _ := json.Marshal(rawMap)
	// The signed payload was produced from the struct without signature fields,
	// not from a map; rebuild it via a helper struct to stay field-order stable.
	base := struct {
		Version   int             `json:"version"`
		FindingID int64           `json:"finding_id,omitempty"`
		Name      string          `json:"name,omitempty"`
		Severity  string          `json:"severity,omitempty"`
		Status    string          `json:"status,omitempty"`
		CreatedAt time.Time       `json:"created_at"`
		Files     []ManifestEntry `json:"files"`
		Algorithm string          `json:"algorithm"`
		PublicKey string          `json:"public_key"`
	}{
		Version: m.Version, FindingID: m.FindingID, Name: m.Name, Severity: m.Severity,
		Status: m.Status, CreatedAt: m.CreatedAt, Files: m.Files, Algorithm: m.Algorithm, PublicKey: m.PublicKey,
	}
	payload, _ := json.Marshal(base)
	_ = copyM
	_ = canon
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), payload, sig) {
		return nil, errors.New("evidence: manifest signature invalid")
	}
	mh := sha256.Sum256(payload)
	if m.ManifestSHA != "" && m.ManifestSHA != hex.EncodeToString(mh[:]) {
		return nil, errors.New("evidence: manifest hash mismatch")
	}
	for _, e := range m.Files {
		b, ok := files[e.Path]
		if !ok {
			return nil, fmt.Errorf("evidence: missing file %s", e.Path)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			return nil, fmt.Errorf("evidence: hash mismatch for %s", e.Path)
		}
	}
	return &m, nil
}

func readAllLimit(r interface{ Read([]byte) (int, error) }, limit int64) ([]byte, error) {
	var buf bytes.Buffer
	_, err := buf.ReadFrom(ioLimitReader{r, limit})
	return buf.Bytes(), err
}

type ioLimitReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (l ioLimitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("limit exceeded")
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

func captureToHAR(c Capture) map[string]any {
	u := c.URL
	if u == "" {
		if m := regexpURL(c.ReqHead); m != "" {
			u = m
		}
	}
	parsed, _ := url.Parse(u)
	req := map[string]any{
		"method": firstNonEmpty(c.Method, "GET"), "url": u,
		"httpVersion": "HTTP/1.1", "headers": harHeaders(c.ReqHead, parsed),
	}
	if parsed != nil {
		req["queryString"] = []any{}
	}
	if len(c.ReqBody) > 0 {
		req["postData"] = map[string]any{"mimeType": "application/octet-stream", "text": string(c.ReqBody)}
	}
	resp := map[string]any{
		"status": c.Status, "statusText": http.StatusText(c.Status), "httpVersion": "HTTP/1.1",
		"headers": harHeaders(c.RespHead, nil),
		"content": map[string]any{"size": len(c.RespBody), "text": string(c.RespBody)},
	}
	return map[string]any{
		"startedDateTime": c.CapturedAt.UTC().Format(time.RFC3339Nano),
		"time":            0, "request": req, "response": resp,
		"cache": map[string]any{}, "timings": map[string]any{"send": 0, "wait": 0, "receive": 0},
	}
}

func harHeaders(head string, u *url.URL) []map[string]string {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	out := []map[string]string{}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.TrimSpace(k) != "" {
			out = append(out, map[string]string{"name": strings.TrimSpace(k), "value": strings.TrimSpace(v)})
		}
	}
	if u != nil && u.Host != "" {
		hasHost := false
		for _, h := range out {
			if strings.EqualFold(h["name"], "Host") {
				hasHost = true
			}
		}
		if !hasHost {
			out = append(out, map[string]string{"name": "Host", "value": u.Host})
		}
	}
	return out
}

// CurlFromCapture renders a replayable curl command capturing method, URL,
// headers and body from a Capture.
func CurlFromCapture(c Capture) string {
	lines := strings.Split(strings.ReplaceAll(c.ReqHead, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
	parts := strings.Fields(lines[0])
	method := c.Method
	if len(parts) >= 1 {
		if parts[0] != "HTTP/1.1" && method == "" {
			method = parts[0]
		}
	}
	if method == "" {
		method = http.MethodGet
	}
	target := c.URL
	if target == "" && len(parts) >= 2 && strings.HasPrefix(parts[1], "http") {
		target = parts[1]
	}
	if target == "" {
		return ""
	}
	var args []string
	args = append(args, "curl", "-sS", "-X", shellQuote(method), shellQuote(target))
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "" || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") {
			continue
		}
		args = append(args, "-H", shellQuote(k+": "+v))
	}
	if len(c.ReqBody) > 0 {
		args = append(args, "--data-binary", shellQuote(string(c.ReqBody)))
	}
	return strings.Join(args, " ")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func regexpURL(head string) string {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
	parts := strings.Fields(lines[0])
	if len(parts) >= 2 && strings.HasPrefix(parts[1], "http") {
		return parts[1]
	}
	return ""
}
