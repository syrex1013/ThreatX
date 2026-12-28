package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxRaceRounds caps the multi-round race loop. One round fires `Width` requests
// that leave together through a release barrier; rounds repeat the same burst so
// a race that only wins sometimes still shows a differing outcome.
const (
	MaxRaceRounds = 25
	MaxRaceWidth  = 50
)

// RaceRequest is the request every burst repeats verbatim.
type RaceRequest struct {
	Method  string
	URL     string
	Header  http.Header
	Body    []byte
	Round   int // 1-based round number, exposed for per-round mutation by RaceRound
	Attempt int // 0-based index within the round
}

// RaceResponse is the normalized outcome of one request in a burst. Bodies are
// hashed, not retained, so a large response cannot flood evidence.
type RaceResponse struct {
	Round    int    `json:"round"`
	Attempt  int    `json:"attempt"`
	Status   int    `json:"status"`
	Size     int    `json:"size"`
	Hash     string `json:"hash"` // sha256 of the body
	Millis   int64  `json:"millis"`
	Location string `json:"location,omitempty"`
	Error    string `json:"error,omitempty"`
}

// RaceRound may rewrite a request per round (e.g. a rotating nonce or a
// different parameter). A nil hook sends the request unchanged.
type RaceRound func(r *RaceRequest)

// RaceResult is the full evidence of a race run.
type RaceResult struct {
	Rounds     int            `json:"rounds"`
	Width      int            `json:"width"`
	Responses  []RaceResponse `json:"responses"`
	Divergence []string       `json:"divergence"` // human-readable differences across the burst
	Winner     bool           `json:"winner"`     // a round produced more than one distinct outcome
}

// Race sends req in synchronized bursts: in each round, `width` requests wait on
// one release channel and leave together, so the server sees them concurrently.
// The client must already carry the task's target gate and egress policy.
//
// A burst is "raced" when its responses are not all identical: differing status,
// size or body hash means the concurrent requests did not share one serialized
// outcome, which is the precondition for every race-condition exploit (double
// spend, coupon reuse, limit bypass). An identical burst is not proof of
// absence, only that this width/rounds did not expose one.
func Race(ctx context.Context, client *http.Client, req RaceRequest, rounds, width int, mutate RaceRound) (RaceResult, error) {
	if client == nil {
		return RaceResult{}, fmt.Errorf("race: nil http client")
	}
	if strings.TrimSpace(req.URL) == "" {
		return RaceResult{}, fmt.Errorf("race: empty URL")
	}
	if strings.TrimSpace(req.Method) == "" {
		req.Method = http.MethodGet
	}
	rounds = clamp(rounds, 1, MaxRaceRounds)
	width = clamp(width, 2, MaxRaceWidth)

	res := RaceResult{Rounds: rounds, Width: width, Responses: make([]RaceResponse, 0, rounds*width)}
	successes := 0
	firstErr := ""
	for round := 1; round <= rounds; round++ {
		burst := make([]RaceRequest, width)
		for i := range burst {
			b := req
			b.Round, b.Attempt = round, i
			if mutate != nil {
				mutate(&b)
			}
			burst[i] = b
		}
		out := make([]RaceResponse, width)
		var wg, ready sync.WaitGroup
		release := make(chan struct{})
		for i := range burst {
			wg.Add(1)
			ready.Add(1)
			go func(i int) {
				defer wg.Done()
				ready.Done()
				<-release // every goroutine is armed before any request leaves
				out[i] = fire(ctx, client, burst[i])
			}(i)
		}
		ready.Wait() // all goroutines are scheduled and waiting on the barrier
		close(release)
		wg.Wait()
		for _, r := range out {
			if r.Error == "" {
				successes++
			} else if firstErr == "" {
				firstErr = r.Error
			}
		}
		res.Responses = append(res.Responses, out...)
		if diff := divergences(out); len(diff) > 0 {
			res.Winner = true
			for _, d := range diff {
				res.Divergence = appendUnique(res.Divergence, fmt.Sprintf("round %d: %s", round, d))
			}
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	if successes == 0 && firstErr != "" {
		return res, fmt.Errorf("race: all requests failed: %s", firstErr)
	}
	return res, nil
}

func fire(ctx context.Context, client *http.Client, r RaceRequest) RaceResponse {
	start := time.Now()
	out := RaceResponse{Round: r.Round, Attempt: r.Attempt}
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, r.Method, r.URL, body)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			hr.Header.Add(k, v)
		}
	}
	resp, err := client.Do(hr)
	out.Millis = time.Since(start).Milliseconds()
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer resp.Body.Close()
	// Bounded read: a race normally answers with a short body, and an unbounded
	// one could stream forever.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	sum := sha256.Sum256(data)
	out.Status, out.Size, out.Hash = resp.StatusCode, len(data), hex.EncodeToString(sum[:8])
	out.Location = resp.Header.Get("Location")
	return out
}

// divergences reports how a burst differs from its most common outcome. All
// failed requests are ignored, since a transport error is not a race outcome.
func divergences(burst []RaceResponse) []string {
	counts := map[string]int{}
	first := map[string]RaceResponse{}
	for _, r := range burst {
		if r.Error != "" {
			continue
		}
		k := outcomeKey(r)
		counts[k]++
		if _, ok := first[k]; !ok {
			first[k] = r
		}
	}
	if len(counts) < 2 {
		return nil
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return counts[keys[i]] > counts[keys[j]] })
	var out []string
	for _, k := range keys[1:] {
		r := first[k]
		out = append(out, fmt.Sprintf("%s x%d (status=%d size=%d)", k, counts[k], r.Status, r.Size))
	}
	return out
}

func outcomeKey(r RaceResponse) string {
	return fmt.Sprintf("status=%d size=%d body=%s loc=%s", r.Status, r.Size, r.Hash, r.Location)
}

func appendUnique(dst []string, v string) []string {
	for _, s := range dst {
		if s == v {
			return dst
		}
	}
	return append(dst, v)
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
