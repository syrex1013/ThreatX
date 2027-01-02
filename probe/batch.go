package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// BatchProbeRequest describes a bounded, self-contained probe batch: one
// endpoint, one mutated parameter (or {value} path placeholder), and the list
// of candidate values to test in one execution. The LLM only receives the
// outlier clusters, never every response body.
type BatchProbeRequest struct {
	URL         string            `json:"url"`
	Method      string            `json:"method,omitempty"`
	Param       string            `json:"param,omitempty"`
	Values      []string          `json:"values"`
	Headers     map[string]string `json:"headers,omitempty"`
	Baseline    string            `json:"baseline,omitempty"`
	Concurrency int               `json:"concurrency,omitempty"`
	MaxBodies   int               `json:"max_bodies,omitempty"`
}

// BatchObservation is the compact result of one request in a batch.
type BatchObservation struct {
	Value     string `json:"value"`
	Status    int    `json:"status"`
	Size      int    `json:"size"`
	LatencyMs int64  `json:"latency_ms"`
	SimHash   uint64 `json:"simhash"`
	JSONKeys  int    `json:"json_keys,omitempty"`
	Error     string `json:"error,omitempty"`
}

// OutlierCluster groups observations that share status, body length bucket and
// SimHash. Only outlier clusters (not the majority baseline cluster) are
// returned to the model.
type OutlierCluster struct {
	Key          string   `json:"key"`
	Status       int      `json:"status"`
	Count        int      `json:"count"`
	Size         int      `json:"size"`
	LengthBucket string   `json:"length_bucket"`
	SimHash      string   `json:"simhash"`
	Samples      []string `json:"samples"`
	Delta        string   `json:"delta,omitempty"`
}

// BatchProbeResult is the compact batch outcome.
type BatchProbeResult struct {
	URL         string            `json:"url"`
	Param       string            `json:"param,omitempty"`
	Method      string            `json:"method"`
	Total       int               `json:"total"`
	Baseline    *BatchObservation `json:"baseline,omitempty"`
	MajorityKey string            `json:"majority_key,omitempty"`
	Clusters    []OutlierCluster  `json:"clusters"`
	Truncated   bool              `json:"truncated,omitempty"`
	Note        string            `json:"note,omitempty"`
}

// ResponseObservation is the compact response shape used to compute deltas.
type ResponseObservation struct {
	Status    int
	Size      int
	LatencyMs int64
	Body      string
	JSONKeys  int
	Hash      string
}

// ComputeResponseDelta renders a compact, LLM-friendly difference between a
// baseline and a variant response (status, size, JSON key count, latency, body
// similarity) instead of raw bodies.
func ComputeResponseDelta(baseline, variant ResponseObservation) string {
	var parts []string
	if baseline.Status != variant.Status {
		parts = append(parts, fmt.Sprintf("status %d->%d", baseline.Status, variant.Status))
	}
	if variant.Size != baseline.Size {
		delta := variant.Size - baseline.Size
		sign := "+"
		if delta < 0 {
			sign = ""
		}
		parts = append(parts, fmt.Sprintf("size %s%dB", sign, delta))
	}
	if variant.JSONKeys != baseline.JSONKeys {
		parts = append(parts, fmt.Sprintf("json_keys %+d", variant.JSONKeys-baseline.JSONKeys))
	}
	if baseline.LatencyMs > 0 || variant.LatencyMs > 0 {
		diff := variant.LatencyMs - baseline.LatencyMs
		if diff > 100 || diff < -100 {
			parts = append(parts, fmt.Sprintf("latency %+dms", diff))
		}
	}
	bh, vh := baseline.Hash, variant.Hash
	if bh == "" && baseline.Body != "" {
		bh = sha256HexString(baseline.Body)
	}
	if vh == "" && variant.Body != "" {
		vh = sha256HexString(variant.Body)
	}
	if bh != "" && vh != "" && bh != vh {
		parts = append(parts, "body_changed")
	}
	if len(parts) == 0 {
		return "no material delta"
	}
	return strings.Join(parts, "; ")
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// SimHash computes a 64-bit SimHash over normalized body tokens. It is used to
// cluster near-identical responses without shipping full bodies to the LLM.
func SimHash(body []byte) uint64 {
	var vec [64]int
	for _, tok := range simhashTokens(string(body)) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(tok))
		v := h.Sum64()
		for i := 0; i < 64; i++ {
			if v&(1<<uint(i)) != 0 {
				vec[i]++
			} else {
				vec[i]--
			}
		}
	}
	var out uint64
	for i := 0; i < 64; i++ {
		if vec[i] > 0 {
			out |= 1 << uint(i)
		}
	}
	return out
}

func simhashTokens(s string) []string {
	fields := strings.Fields(strings.ToLower(s))
	if len(fields) == 0 {
		return nil
	}
	if len(fields) > 400 {
		fields = fields[:400]
	}
	return fields
}

// SimHashDistance is the Hamming distance between two SimHashes.
func SimHashDistance(a, b uint64) int {
	x := a ^ b
	n := 0
	for x != 0 {
		n += int(x & 1)
		x >>= 1
	}
	return n
}

func lengthBucket(n int) string {
	switch {
	case n == 0:
		return "0"
	case n < 128:
		return "<128"
	case n < 1024:
		return "128-1k"
	case n < 8192:
		return "1k-8k"
	case n < 65536:
		return "8k-64k"
	default:
		return ">64k"
	}
}

func observationKey(o BatchObservation) string {
	if o.Error != "" {
		return fmt.Sprintf("err:%s:%s", lengthBucket(len(o.Error)), o.Error[:min(len(o.Error), 32)])
	}
	return fmt.Sprintf("%d:%s:%016x", o.Status, lengthBucket(o.Size), o.SimHash)
}

// ClusterOutliers groups observations and returns only clusters that differ
// materially from the majority cluster. Pure and deterministic for tests.
func ClusterOutliers(obs []BatchObservation, baseline *BatchObservation) (majorityKey string, clusters []OutlierCluster) {
	if len(obs) == 0 {
		return "", nil
	}
	groups := map[string][]BatchObservation{}
	for _, o := range obs {
		k := observationKey(o)
		groups[k] = append(groups[k], o)
	}
	bestKey, bestCount := "", -1
	for k, g := range groups {
		if len(g) > bestCount || (len(g) == bestCount && k < bestKey) {
			bestKey, bestCount = k, len(g)
		}
	}
	for k, g := range groups {
		if k == bestKey && baseline == nil {
			continue
		}
		first := g[0]
		if baseline != nil {
			sameStatus := first.Status == baseline.Status
			dist := SimHashDistance(first.SimHash, baseline.SimHash)
			sizeDelta := first.Size - baseline.Size
			if sizeDelta < 0 {
				sizeDelta = -sizeDelta
			}
			ratio := 0.0
			if baseline.Size > 0 {
				ratio = float64(sizeDelta) / float64(baseline.Size)
			}
			if sameStatus && dist <= 6 && ratio < 0.15 && first.Error == "" && baseline.Error == "" {
				continue
			}
		}
		samples := make([]string, 0, min(len(g), 5))
		for _, o := range g {
			if len(samples) >= 5 {
				break
			}
			if o.Value != "" {
				samples = append(samples, o.Value)
			}
		}
		cl := OutlierCluster{
			Key: k, Status: first.Status, Count: len(g), Size: first.Size,
			LengthBucket: lengthBucket(first.Size), SimHash: fmt.Sprintf("%016x", first.SimHash),
			Samples: samples,
		}
		if first.Error != "" {
			cl.Delta = "error: " + first.Error
		} else if baseline != nil {
			cl.Delta = ComputeResponseDelta(
				ResponseObservation{Status: baseline.Status, Size: baseline.Size, LatencyMs: baseline.LatencyMs, JSONKeys: baseline.JSONKeys},
				ResponseObservation{Status: first.Status, Size: first.Size, LatencyMs: first.LatencyMs, JSONKeys: first.JSONKeys},
			)
		}
		clusters = append(clusters, cl)
	}
	sort.SliceStable(clusters, func(i, j int) bool {
		if clusters[i].Count != clusters[j].Count {
			return clusters[i].Count < clusters[j].Count
		}
		return clusters[i].Key < clusters[j].Key
	})
	return bestKey, clusters
}

// BatchProbe executes the bounded batch against the caller's scope-gated client.
func BatchProbe(ctx context.Context, client *http.Client, req BatchProbeRequest) (BatchProbeResult, error) {
	res := BatchProbeResult{URL: req.URL, Param: req.Param, Method: req.Method, Clusters: []OutlierCluster{}}
	if client == nil {
		return res, fmt.Errorf("batch probe: nil http client")
	}
	if strings.TrimSpace(req.URL) == "" {
		return res, fmt.Errorf("batch probe: url is required")
	}
	if len(req.Values) == 0 {
		return res, fmt.Errorf("batch probe: values are required")
	}
	if len(req.Values) > 64 {
		res.Truncated = true
		req.Values = req.Values[:64]
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	res.Method = method
	conc := req.Concurrency
	if conc <= 0 {
		conc = 8
	}
	if conc > 16 {
		conc = 16
	}
	runOne := func(value string) BatchObservation {
		o := BatchObservation{Value: value, Status: -1}
		target, err := batchProbeURL(req.URL, req.Param, value)
		if err != nil {
			o.Error = err.Error()
			return o
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		hreq, err := http.NewRequestWithContext(rctx, method, target, nil)
		if err != nil {
			o.Error = err.Error()
			return o
		}
		for k, v := range req.Headers {
			hreq.Header.Set(k, v)
		}
		start := time.Now()
		resp, err := client.Do(hreq)
		o.LatencyMs = time.Since(start).Milliseconds()
		if err != nil {
			o.Error = err.Error()
			return o
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		o.Status = resp.StatusCode
		o.Size = len(body)
		o.SimHash = SimHash(body)
		o.JSONKeys = countTopLevelJSONKeys(body)
		return o
	}
	var baseline *BatchObservation
	if req.Baseline != "" || req.Param != "" || strings.Contains(req.URL, "{value}") {
		b := runOne(req.Baseline)
		baseline = &b
		res.Baseline = baseline
	}
	obs := make([]BatchObservation, len(req.Values))
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)
	for i, v := range req.Values {
		wg.Add(1)
		go func(i int, v string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			obs[i] = runOne(v)
		}(i, v)
	}
	wg.Wait()
	res.Total = len(obs)
	res.MajorityKey, res.Clusters = ClusterOutliers(obs, baseline)
	res.Note = "only outlier clusters are returned; bodies are summarized by status, size bucket and SimHash"
	return res, nil
}

func batchProbeURL(raw, param, value string) (string, error) {
	if strings.Contains(raw, "{value}") {
		return strings.ReplaceAll(raw, "{value}", url.PathEscape(value)), nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if param != "" {
		q := u.Query()
		q.Set(param, value)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

func countTopLevelJSONKeys(body []byte) int {
	trim := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trim, "{") {
		return 0
	}
	var m map[string]any
	if json.Unmarshal([]byte(trim), &m) != nil {
		return 0
	}
	return len(m)
}

// StripBoilerplate removes markup/style/script noise and oversized data URIs
// from tool output before it enters the model context. For JSON it returns
// compact JSON unchanged in shape.
func StripBoilerplate(contentType, body string) string {
	if body == "" {
		return ""
	}
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(body), "{") || strings.HasPrefix(strings.TrimSpace(body), "[") {
		return strings.TrimSpace(body)
	}
	s := body
	for _, tag := range []string{"script", "style", "svg", "noscript", "template"} {
		s = stripHTMLBlock(s, tag)
	}
	// Remove HTML comments.
	for {
		start := strings.Index(s, "<!--")
		if start < 0 {
			break
		}
		end := strings.Index(s[start:], "-->")
		if end < 0 {
			s = s[:start]
			break
		}
		s = s[:start] + s[start+end+3:]
	}
	// Strip data URIs (base64 blobs are pure context noise).
	for {
		i := strings.Index(s, "data:")
		if i < 0 {
			break
		}
		semi := strings.Index(s[i:], ";base64,")
		if semi < 0 {
			break
		}
		end := i + semi + len(";base64,")
		for end < len(s) && s[end] != '"' && s[end] != '\'' && s[end] != ')' && s[end] != ' ' && s[end] != '\n' {
			end++
		}
		s = s[:i] + "[data-uri]" + s[end:]
	}
	// Drop tags, keep text.
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch r {
		case '<':
			inTag = true
			b.WriteByte(' ')
		case '>':
			inTag = false
		default:
			if !inTag {
				b.WriteRune(r)
			}
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func stripHTMLBlock(s, tag string) string {
	open, closeTag := "<"+tag, "</"+tag+">"
	for {
		low := strings.ToLower(s)
		start := strings.Index(low, open)
		if start < 0 {
			return s
		}
		end := strings.Index(low[start:], closeTag)
		if end < 0 {
			return s[:start]
		}
		s = s[:start] + s[start+end+len(closeTag):]
	}
}
