package agent

import (
	"strings"
	"testing"
)

func TestTokenCounterCountsBPE(t *testing.T) {
	count := tokenCounter()
	// 100 'a's merge into a handful of BPE tokens; the bytes/4 fallback
	// would report 25. A real count well under that proves the codec loaded.
	if n := count(strings.Repeat("a", 100)); n > 15 {
		t.Fatalf("count %d — cl100k BPE ranks did not load (fallback bytes/4?)", n)
	}
	// Deterministic and monotone on ordinary prose.
	prose := "The quick brown fox jumps over the lazy dog. "
	if a, b := count(prose), count(prose); a != b {
		t.Fatalf("count not deterministic: %d vs %d", a, b)
	}
	if n := count(prose + prose); n <= count(prose) {
		t.Fatalf("count did not grow with input: %d vs %d", n, count(prose))
	}
}
