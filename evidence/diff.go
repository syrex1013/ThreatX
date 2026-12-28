package evidence

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// ResponseSnapshot is one side of a vulnerability/remediation comparison.
type ResponseSnapshot struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    string              `json:"body,omitempty"`
}

// HeaderDiff reports one changed header.
type HeaderDiff struct {
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// DiffResult describes differences between before and after responses.
type DiffResult struct {
	StatusChanged  bool         `json:"status_changed"`
	BeforeStatus   int          `json:"before_status"`
	AfterStatus    int          `json:"after_status"`
	Headers        []HeaderDiff `json:"headers,omitempty"`
	BodyChanged    bool         `json:"body_changed"`
	BodySimilarity float64      `json:"body_similarity"`
	LinesAdded     int          `json:"lines_added"`
	LinesRemoved   int          `json:"lines_removed"`
	UnifiedDiff    string       `json:"unified_diff,omitempty"`
	Summary        string       `json:"summary"`
}

// DiffResponses compares two response snapshots and produces a structured
// diff with body similarity and a bounded line diff.
func DiffResponses(before, after ResponseSnapshot) DiffResult {
	d := DiffResult{BeforeStatus: before.Status, AfterStatus: after.Status}
	d.StatusChanged = before.Status != after.Status
	names := map[string]bool{}
	for k := range before.Headers {
		names[strings.ToLower(k)] = true
	}
	for k := range after.Headers {
		names[strings.ToLower(k)] = true
	}
	var sorted []string
	for k := range names {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		bv := strings.Join(headerLookup(before.Headers, k), ", ")
		av := strings.Join(headerLookup(after.Headers, k), ", ")
		if bv != av {
			d.Headers = append(d.Headers, HeaderDiff{Name: k, Before: bv, After: av})
		}
	}
	d.BodyChanged = before.Body != after.Body
	if d.BodyChanged {
		diff, added, removed := lineDiff(before.Body, after.Body, 400)
		d.LinesAdded, d.LinesRemoved = added, removed
		d.UnifiedDiff = diff
	}
	d.BodySimilarity = similarity(before.Body, after.Body)
	parts := []string{}
	if d.StatusChanged {
		parts = append(parts, fmt.Sprintf("status %d → %d", before.Status, after.Status))
	} else {
		parts = append(parts, fmt.Sprintf("status=%d", before.Status))
	}
	if len(d.Headers) > 0 {
		parts = append(parts, fmt.Sprintf("%d header(s) changed", len(d.Headers)))
	}
	if d.BodyChanged {
		parts = append(parts, fmt.Sprintf("body %.1f%% similar (+%d/-%d lines)", d.BodySimilarity*100, d.LinesAdded, d.LinesRemoved))
	} else {
		parts = append(parts, "body identical")
	}
	d.Summary = strings.Join(parts, "; ")
	return d
}

// ParseHTTPResponse parses one raw HTTP response (head + body) into a snapshot.
func ParseHTTPResponse(raw []byte) (ResponseSnapshot, error) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		return ResponseSnapshot{}, err
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	return ResponseSnapshot{Status: resp.StatusCode, Headers: cloneHeaders(resp.Header), Body: buf.String()}, nil
}

// DiffRawHTTP parses two raw HTTP responses and diffs them.
func DiffRawHTTP(before, after []byte) (DiffResult, error) {
	b, err := ParseHTTPResponse(before)
	if err != nil {
		return DiffResult{}, fmt.Errorf("before: %w", err)
	}
	a, err := ParseHTTPResponse(after)
	if err != nil {
		return DiffResult{}, fmt.Errorf("after: %w", err)
	}
	return DiffResponses(b, a), nil
}

// DiffJSON is a convenience wrapper around json-encoded response snapshots.
func DiffJSON(before, after []byte) (DiffResult, error) {
	var b, a ResponseSnapshot
	if err := json.Unmarshal(before, &b); err != nil {
		return DiffResult{}, fmt.Errorf("before: %w", err)
	}
	if err := json.Unmarshal(after, &a); err != nil {
		return DiffResult{}, fmt.Errorf("after: %w", err)
	}
	return DiffResponses(b, a), nil
}

func cloneHeaders(h http.Header) map[string][]string {
	out := map[string][]string{}
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func headerLookup(h map[string][]string, name string) []string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

func similarity(a, b string) float64 {
	if a == b {
		return 1
	}
	tokA := tokens(a)
	tokB := tokens(b)
	if len(tokA) == 0 && len(tokB) == 0 {
		return 1
	}
	inter := 0
	for k := range tokA {
		if tokB[k] {
			inter++
		}
	}
	union := len(tokA) + len(tokB) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func tokens(s string) map[string]bool {
	out := map[string]bool{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out[cur.String()] = true
			cur.Reset()
		}
	}
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// lineDiff returns a bounded unified-style line diff and counts of added and
// removed lines. It uses a simple LCS DP for small/medium bodies and falls back
// to a prefix/suffix match for very large inputs.
func lineDiff(a, b string, maxLines int) (string, int, int) {
	al := strings.Split(a, "\n")
	bl := strings.Split(b, "\n")
	if maxLines <= 0 {
		maxLines = 400
	}
	if len(al) > 1200 || len(bl) > 1200 {
		prefix := 0
		for prefix < len(al) && prefix < len(bl) && al[prefix] == bl[prefix] {
			prefix++
		}
		var d strings.Builder
		added := len(bl) - prefix
		removed := len(al) - prefix
		fmt.Fprintf(&d, "@@ -%d,%d +%d,%d @@\n", prefix+1, removed, prefix+1, added)
		for i := prefix; i < prefix+removed && i < prefix+maxLines; i++ {
			d.WriteString("-" + al[i] + "\n")
		}
		for i := prefix; i < prefix+added && i < prefix+maxLines; i++ {
			d.WriteString("+" + bl[i] + "\n")
		}
		return d.String(), added, removed
	}
	n, m := len(al), len(bl)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				lcs[i][j] = 1 + lcs[i+1][j+1]
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out strings.Builder
	added, removed, printed := 0, 0, 0
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && al[i] == bl[j]:
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			added++
			if printed < maxLines {
				out.WriteString("+" + bl[j] + "\n")
				printed++
			}
			j++
		case i < n:
			removed++
			if printed < maxLines {
				out.WriteString("-" + al[i] + "\n")
				printed++
			}
			i++
		}
	}
	if printed >= maxLines {
		out.WriteString("... diff truncated ...\n")
	}
	return out.String(), added, removed
}
