package agent

import (
	"embed"
	"encoding/base64"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/pkoukk/tiktoken-go"
)

// cl100k_base.tiktoken is the BPE rank table for the cl100k_base encoding
// (the de-facto standard for current frontier models), embedded so token
// counting works offline. It is ~1.7MB; the stock loaders embed every
// encoding's ranks (~7MB compiled into the binary) — we only ship this one.
//
// Source: github.com/pkoukk/tiktoken-go-loader assets (MIT), itself derived
// from OpenAI's public tiktoken encodings.
//
//go:embed cl100k_base.tiktoken
var cl100kBPE embed.FS

// cl100kLoader implements tiktoken.BpeLoader over the embedded rank file.
type cl100kLoader struct{}

func (cl100kLoader) LoadTiktokenBpe(tiktokenBpeFile string) (map[string]int, error) {
	if path.Base(tiktokenBpeFile) != "cl100k_base.tiktoken" {
		return nil, fmt.Errorf("tiktoken: only cl100k_base is embedded (got %s)", tiktokenBpeFile)
	}
	contents, err := cl100kBPE.ReadFile("cl100k_base.tiktoken")
	if err != nil {
		return nil, err
	}
	bpeRanks := make(map[string]int, len(contents)/8)
	for _, line := range strings.Split(string(contents), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("tiktoken: malformed rank line")
		}
		token, err := base64.StdEncoding.DecodeString(parts[0])
		if err != nil {
			return nil, err
		}
		rank, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, err
		}
		bpeRanks[string(token)] = rank
	}
	return bpeRanks, nil
}

// tokenCounter is the cl100k_base BPE token counter, loaded once. It falls
// back to the historical bytes/4 estimate if the codec can't initialize —
// budgeting must never break compaction.
var tokenCounter = sync.OnceValue(func() func(string) int {
	tiktoken.SetBpeLoader(cl100kLoader{})
	tk, err := tiktoken.GetEncoding("cl100k_base")
	if err != nil {
		return func(s string) int { return len(s) / 4 }
	}
	return func(s string) int { return len(tk.EncodeOrdinary(s)) }
})
